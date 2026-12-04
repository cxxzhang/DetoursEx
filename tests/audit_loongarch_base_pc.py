"""Compare explicit PC references in Vol. 1 ch. 2/3 pseudocode to QEMU's base translations."""

import argparse
import html
from pathlib import Path
import re


def manual_instructions(path):
    text = path.read_text()
    start = text.index('<h2 id="basic-integer-instructions">')
    end = text.index('<h2 id="overview-of-privileged-resources">', start)
    names = set()
    for block in re.findall(r'<pre\b[^>]*><code>(.*?)</code></pre>', text[start:end], re.S):
        current = None
        for line in html.unescape(block).splitlines():
            label = re.fullmatch(r'([A-Z][A-Z0-9_.]*):\s*', line)
            if label:
                current = label[1].lower()
            elif re.search(r'\bPC\b', line):
                if current is None:
                    raise ValueError(f'unclassified PC reference: {line}')
                names.add(current)
    return names


def qemu_instructions(root):
    directory = root / 'target/loongarch/tcg/insn_trans'
    arithmetic = (directory / 'trans_arith.c.inc').read_text()
    branches = (directory / 'trans_branch.c.inc').read_text()
    names = set(re.findall(r'^TRANS\((\w+), \w+, gen_pc,', arithmetic, re.M))
    names.update(re.findall(r'^TRANS\((\w+),', branches, re.M))
    names.update(re.findall(r'^static bool trans_(\w+)\(', branches, re.M))
    return names


def audit_gnu(path):
    text = re.sub(r'/\*.*?\*/', '', path.read_text(), flags=re.S)
    tables = re.findall(r'struct loongarch_opcode (\w+)\[\]\s*=\s*\{(.*?)\n\};', text, re.S)
    registered = set(re.findall(r'\b(loongarch_\w+_opcodes)\s*,', text[text.index('loongarch_ASEs[]'):]))
    if not registered or registered != {name for name, _ in tables}:
        raise ValueError('GNU opcode table registration mismatch')
    pc_names = 'pcaddi pcalau12i pcaddu12i pcaddu18i'.split()
    expected = {name: (opcode << 25, 0xfe000000) for opcode, name in enumerate(pc_names, 12)}
    for major, name in enumerate('beqz bnez - jirl b bl beq bne blt bge bltu bgeu'.split(), 16):
        if name != '-':
            expected[name] = (major << 26, 0xfc000000)
    expected.update(bceqz=(0x48000000, 0xfc000300), bcnez=(0x48000100, 0xfc000300),
                    jiscr0=(0x48000200, 0xfc0003e0), jiscr1=(0x48000300, 0xfc0003e0))
    regions = list(expected.values()) + [(0x48000000, 0xfc000000)]
    found, aliases = set(), set()
    total = 0
    for table, body in tables:
        for row in re.findall(r'\{([^{}]*)\}', body):
            value, mask, fields = row.strip().split(',', 2)
            value, mask = int(value, 0), int(mask, 0)
            if not mask:
                continue
            total += 1
            name, operands, rest = re.fullmatch(r'\s*"([^"]+)"\s*,\s*"([^"]*)"\s*,(.*)', fields, re.S).groups()
            overlap = any(not ((value ^ test) & mask & bits) for test, bits in regions)
            if not overlap and 'jmp_opcodes' not in table and not any(arg.startswith('sb') for arg in operands.split(',')):
                continue
            if 'INSN_DIS_ALIAS' in rest:
                parents = [parent for parent, (test, bits) in expected.items()
                           if mask & bits == bits and value & bits == test]
                if len(parents) != 1:
                    raise ValueError(f'{table}: ambiguous or unknown alias {name}: {parents}')
                aliases.add((name, parents[0]))
            elif expected.get(name) != (value, mask):
                raise ValueError(f'{table}: unreviewed {name}: {value:#010x}/{mask:#010x}')
            else:
                found.add(name)
    print(f'GNU: {len(tables)} tables, {total} encoded rows, {len(found)} canonical candidates')
    print('GNU matching aliases:', ', '.join(f'{name}={parent}' for name, parent in sorted(aliases)))
    return found == set(expected)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('manual_html', type=Path)
    parser.add_argument('qemu_source', type=Path)
    parser.add_argument('--gnu-opcodes', type=Path)
    args = parser.parse_args()
    manual = manual_instructions(args.manual_html)
    qemu = qemu_instructions(args.qemu_source)
    reviewed = set('pcaddi pcalau12i pcaddu12i pcaddu18i beq bne blt bge bltu bgeu '
                   'beqz bnez bceqz bcnez b bl jirl'.split())
    for name, found in [('manual', manual), ('QEMU', qemu)]:
        print(f'{name} ({len(found)}):', ' '.join(sorted(found)))
    matches = manual == qemu == reviewed
    if args.gnu_opcodes:
        matches = audit_gnu(args.gnu_opcodes) and matches
    return 0 if matches else 1


if __name__ == '__main__':
    raise SystemExit(main())
