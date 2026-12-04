extern void sink_frame(long *words);

long caller_frame(long value)
{
    long words[32];
    words[0] = value;
    words[31] = value + 7;
    sink_frame(words);
    return words[0] + words[31];
}

long caller_tail(long *word, long (*callback)(long), long value)
{
    *word = value;
    return callback(value + 7);
}

long caller_tail_bare(long (*callback)(long), long value)
{
    return callback(value + 7);
}

long caller_tail_table(long (**callbacks)(long), long value)
{
    return callbacks[2](value + 7);
}

long caller_forward(long (*target)(long), long value)
{
    return target(value);
}

long caller_forward_table(long (**targets)(long), long value)
{
    return targets[2](value);
}

long caller_forward_compact(long value, long (*target)(long))
{
    return target(value);
}

long caller_forward_compact_table(long value, long (**targets)(long))
{
    return targets[2](value);
}
