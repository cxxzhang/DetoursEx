int compressed_read_words(volatile int *words, int value)
{
    (void)value;
    return *words;
}

int compressed_set_words(volatile int *words, int mask)
{
    int previous = *words;
    *words = previous | mask;
    return previous;
}

int compressed_clear_words(volatile int *words, int mask)
{
    int previous = *words;
    *words = previous & ~mask;
    return previous;
}

int compressed_toggle_words(volatile int *words, int mask)
{
    int previous = *words;
    *words = previous ^ mask;
    return previous;
}

int compressed_min_words(volatile int *words, int value)
{
    int bound = *words;
    return value < bound ? value : bound;
}

int compressed_max_words(volatile int *words, int value)
{
    int bound = *words;
    return value > bound ? value : bound;
}

int compressed_gate_words(volatile int *words, int value)
{
    int enabled = *words;
    return enabled ? value : enabled;
}

int compressed_exchange_words(volatile int *words, int value)
{
    int previous = *words;
    *words = value;
    return previous;
}

int compressed_accumulate_words(volatile int *words, int value)
{
    int sum = *words + value;
    *words = sum;
    return sum;
}

int compressed_fill_words(volatile int *words, int value)
{
    int previous = words[0];
    words[0] = value;
    words[1] = value;
    words[2] = value;
    words[3] = value;
    return previous;
}

int compressed_update_words(volatile int *words, int value)
{
    int previous = words[0];
    words[0] = value;
    words[1] = 0;
    words[2] = value;
    words[3] = 0;
    words[4] = value;
    words[5] = 0;
    words[6] = value;
    words[7] = 0;
    return previous;
}

int compressed_order_words(volatile int *words, int value)
{
    int previous = words[0];
    if (previous < value) {
        words[1] = previous + value;
        words[2] = previous - value;
    } else {
        words[1] = previous - value;
        words[2] = previous + value;
    }
    return previous;
}

int compressed_adjust_words(volatile int *words, int value)
{
    int previous = words[0];
    int sum = previous + value;
    words[1] = sum;
    if (previous != value) {
        words[2] = previous - value;
        words[3] = sum;
    }
    return previous;
}

void compressed_repeat_words(volatile unsigned *words, unsigned value)
{
    for (;;) {
        ++words[0];
        words[1] = value;
        words[2] = 0;
        words[3] = value;
    }
}

int compressed_count_words(volatile int *words, int value)
{
    unsigned remaining = 4;
    do {
        words[0] = value;
        words[1] = 0;
        words[2] = value;
        words[3] = 0;
        words[4] = value;
        ++value;
    } while (--remaining);
    return value;
}

int compressed_advance_words(volatile int *words, int value)
{
    int limit = value + 4;
    do {
        words[0] = value++;
        words[1] = 0;
        words[2] = value;
        words[3] = 0;
        words[4] = value;
    } while (value != limit);
    return value;
}
