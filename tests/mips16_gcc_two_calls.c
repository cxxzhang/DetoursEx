extern long sink(long);

long caller_twice(long value)
{
    long first = sink(value);
    return sink(first) + value;
}
