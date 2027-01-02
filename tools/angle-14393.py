"""Adapt the staged ARM ANGLE DLLs for Mobile 1607. Requires pefile and LLVM."""
from pathlib import Path
import subprocess
import struct
import sys
import tempfile

import pefile


def run(stage, llvm, work):
    def tool(name, *args):
        subprocess.run([str(llvm / name), *args], cwd=work, check=True)

    # Private names avoid shadowing the system's own API-set resolution.
    aliases = {b'kernel32.dll': b'kernl32.dll', b'ole32.dll': b'ole3x.dll'}
    needed = {alias: set() for alias in aliases.values()}
    patched = {}
    for filename in ('libGLESv2.dll', 'libEGL.dll', 'mozglue.dll'):
        path = stage / filename
        data = bytearray(path.read_bytes())
        pe = pefile.PE(data=bytes(data), fast_load=True)
        if pe.FILE_HEADER.Machine != 0x1c4:
            raise ValueError(f'{filename}: expected ARMNT')
        pe.parse_data_directories(directories=[1])
        for imp in pe.DIRECTORY_ENTRY_IMPORT:
            name = imp.dll.lower()
            alias = aliases.get(name, name)
            if alias not in needed:
                continue
            needed[alias].update(x.name.decode('ascii') for x in imp.imports)
            pos = pe.get_offset_from_rva(imp.struct.Name)
            data[pos:pos+len(name)] = alias.ljust(len(name), b'\0')
        patched[path] = data

    # Reuse the contracts already shipped alongside Megler. Prefer the
    # newest staged contract for a symbol when several versions export it.
    contracts = {}
    for path in sorted(stage.glob('api-ms-win-core-*.dll')):
        data = bytearray(path.read_bytes())
        pe = pefile.PE(data=bytes(data), fast_load=True)
        pe.parse_data_directories(directories=[0])
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            # Older release forwarders have the same Thumb-bit issue as
            # newly linked DLLs. Repair only verified, truncated host names.
            if exp.forwarder and exp.forwarder.startswith((b'ernelbase.', b'ombase.')):
                target = (b'k' if exp.forwarder.startswith(b'e') else b'c') + exp.forwarder
                if not exp.address & 1 or pe.get_string_at_rva(exp.address - 1) != target:
                    raise ValueError(f'{path}: unexpected forwarder {exp.forwarder}')
                struct.pack_into('<I', data, exp.address_offset, exp.address - 1)
                patched[path] = data
            if exp.name:
                contracts[exp.name.decode('ascii')] = path.stem

    wrappers = {'VerifyVersionInfoW', 'VerSetConditionMask', 'GetTempPathA',
                'WerRegisterRuntimeExceptionModule', 'WerUnregisterRuntimeExceptionModule'}
    # Build import libraries without needing a Windows SDK on the repack host.
    libs = []
    for symbol in ('GetModuleHandleW', 'GetProcAddress', 'GetTempPathW', 'WideCharToMultiByte'):
        (work / 'import.def').write_text(f'LIBRARY {contracts[symbol]}.dll\nEXPORTS\n {symbol}\n')
        libs.append(symbol + '.lib')
        tool('lld-link', '/lib', '/machine:arm', '/def:import.def', '/out:' + libs[-1])
    tool('clang', '--target=armv7-windows-msvc', '-Oz', '-ffreestanding', '-c',
         str(Path(__file__).resolve().with_suffix('.c')), '-o', 'compat.obj')
    # LLD needs an input object even for a forwarder-only DLL.
    (work / 'empty.c').write_text('/* forwarders only */\n')
    tool('clang', '--target=armv7-windows-msvc', '-c', 'empty.c', '-o', 'empty.obj')
    for alias, names in needed.items():
        dll = alias.decode()
        kernel = alias == aliases[b'kernel32.dll']
        exports = sorted(names - wrappers if kernel else names)
        lines = [f'{n}={contracts[n]}.{n}' for n in exports]
        (work / 'exports.def').write_text('EXPORTS\n' + '\n'.join(lines) + '\n')
        tool('lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:arm',
             '/appcontainer', '/def:exports.def', '/out:' + dll,
             *(['compat.obj', *libs] if kernel else ['empty.obj']))
        data = bytearray((work / dll).read_bytes())
        pe = pefile.PE(data=bytes(data))
        # Some LLD versions set the ARM Thumb bit even on forwarder RVAs.
        # Those point to strings, so an extra byte drops the initial 'a'.
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = exp.name.decode()
            if name not in exports:
                continue
            target = f'{contracts[name]}.{name}'.encode()
            if exp.forwarder != target:
                if not exp.address & 1 or pe.get_string_at_rva(exp.address - 1) != target:
                    raise ValueError(f'{dll}: bad forwarder for {name}')
                struct.pack_into('<I', data, exp.address_offset, exp.address - 1)
        pe = pefile.PE(data=bytes(data))
        for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = exp.name.decode()
            if name in exports and exp.forwarder != f'{contracts[name]}.{name}'.encode():
                raise ValueError(f'{dll}: invalid target for {name}')
        missing = names - {e.name.decode() for e in pe.DIRECTORY_ENTRY_EXPORT.symbols}
        if missing:
            raise ValueError(f'{dll}: missing {missing}')
        patched[stage / dll] = data
        print(f'{dll}: verified {len(names)} ARM imports')
    for path, data in patched.items():
        path.write_bytes(data)


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(tmp))
