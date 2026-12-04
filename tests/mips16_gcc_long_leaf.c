long update_longs(volatile long *words, long value)
{
    long previous = words[0];
    words[1] = previous + value;
    words[2] = previous - value;
    words[128] = value;
    return previous;
}

long update_longs_extended(volatile long *words, long value)
{
    long previous = words[-3];
    words[128] = previous + value;
    words[1] = previous - value;
    return previous;
}

long read_long(volatile long *word, long unused)
{
    (void)unused;
    return *word;
}

long exchange_long(volatile long *word, long value)
{
    long previous = *word;
    *word = value;
    return previous;
}

long accumulate_long(volatile long *word, long value)
{
    long sum = *word + value;
    *word = sum;
    return sum;
}

long literal_long(long unused)
{
    (void)unused;
    return 0x1234567887654321L;
}

long add_literal_long(long value)
{
    return value + 0x1234567887654321L;
}

long scale_literal_long(long value)
{
    return (value + 0x1234567887654321L) * 2;
}

long scale_by_131072(long value)
{
    return value * 131072L;
}

unsigned long shift_left_40(unsigned long value)
{
    return value << 40;
}

long complement_long(long value)
{
    return ~value;
}

unsigned long fold_bits(unsigned long value)
{
    value ^= value << 7;
    value ^= value << 3;
    return value ^ (value << 17);
}

unsigned long mix_bits(unsigned long left, unsigned long right)
{
    return ((~left ^ right) + (left & right)) ^ (right << 3);
}

unsigned long conditional_bits(unsigned long value, unsigned long seed)
{
    if (value) seed ^= value << 7;
    return ~seed;
}

unsigned long loop_bits(unsigned long value, unsigned long seed)
{
    while (value) {
        seed ^= value;
        value <<= 1;
    }
    return ~seed;
}

unsigned long select_shift(unsigned long value, unsigned long seed)
{
    if (value) return seed << 17;
    return ~seed;
}

unsigned long select_bits(unsigned long left, unsigned long right)
{
    if (!left) return ~right;
    if (!right) return left << 4;
    return left ^ right;
}

unsigned long min_unsigned(unsigned long left, unsigned long right)
{
    return left < right ? left : right;
}

unsigned long below_byte_limit(unsigned long value)
{
    return value < 255;
}

unsigned long below_unsigned_limit(unsigned long value)
{
    return value < (unsigned long)-31;
}

long below_signed_limit(long value)
{
    return value < -31;
}

long exchange_signed_byte(signed char *words, signed char value)
{
    long previous = words[1];
    words[2] = value;
    return previous;
}

long exchange_unsigned_half(unsigned short *words, unsigned short value)
{
    long previous = words[3];
    words[4] = value;
    return previous;
}

long exchange_signed_half(short *words, short value)
{
    long previous = words[-3];
    words[69] = value;
    return previous;
}

long exchange_unsigned_byte(unsigned char *words, unsigned char value)
{
    long previous = words[75];
    words[-3] = value;
    return previous;
}

long truncate_word(long value)
{
    return (int)value;
}

long write_signed_byte(volatile signed char *words, long value)
{
    long previous = words[1];
    words[2] = value;
    return previous;
}

long write_unsigned_byte(volatile unsigned char *words, long value)
{
    long previous = words[1];
    words[2] = value;
    return previous;
}

long write_signed_half(volatile short *words, long value)
{
    long previous = words[3];
    words[4] = value;
    return previous;
}

long write_unsigned_half(volatile unsigned short *words, long value)
{
    long previous = words[3];
    words[4] = value;
    return previous;
}

long store_literal_long(volatile long *word, long value)
{
    *word = 0x1234567887654321L;
    return value + 0x1234567887654321L;
}

long store_then_literal(volatile long *word, long value)
{
    *word = value;
    return 0x1234567887654321L;
}

long load_plus_literal(volatile long *word)
{
    return *word + 0x1234567887654321L;
}
