extern long sink(long);

long caller(long value)
{
    return sink(value) + 1;
}
