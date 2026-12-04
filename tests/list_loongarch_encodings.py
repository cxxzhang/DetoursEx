"""Print the canonical instruction inventory from GNU opcodes/loongarch-opc.c."""

import re
import sys
from pathlib import Path


def policy(name, group):
    if name in {'break', 'syscall', 'dbcl', 'hvcl', 'asrtle.d', 'asrtgt.d', 'jiscr1'}:
        return 'reject'
    if group in {'privilege', 'lvz'}:
        return 'privileged'
    if name in {'pcaddi', 'pcalau12i', 'pcaddu12i', 'pcaddu18i'}:
        return 'address'
    if name in {'b', 'bl', 'beq', 'bne', 'blt', 'bge', 'bltu', 'bgeu', 'beqz', 'bnez', 'bceqz', 'bcnez'}:
        return 'branch'
    if name in {'jirl', 'jiscr0'}:
        return name
    return 'copy'


def main(path):
    text = re.sub(r'/\*.*?\*/', '', path.read_text(), flags=re.S)
    tables = re.findall(r'struct loongarch_opcode loongarch_(\w+)_opcodes\[\]\s*=\s*\{(.*?)\n\};', text, re.S)
    if not tables:
        raise ValueError('no opcode tables found')
    print('group\tmnemonic\tmatch\tmask\tpolicy')
    for group, body in tables:
        for row in re.findall(r'\{([^{}]*)\}', body):
            match, mask, fields = row.strip().split(',', 2)
            if not int(mask, 0) or 'INSN_DIS_ALIAS' in fields:
                continue
            name = re.match(r'\s*"([^"]+)"', fields)[1]
            print(group, name, f'{int(match, 0):08x}', f'{int(mask, 0):08x}', policy(name, group), sep='\t')


if __name__ == '__main__':
    main(Path(sys.argv[1]))
