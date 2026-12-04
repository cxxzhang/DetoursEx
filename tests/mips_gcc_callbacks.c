long callback_once(long (*callback)(long), long value)
{
    return callback(value) + 7;
}

long callback_twice(long (*callback)(long), long value)
{
    long first = callback(value);
    return callback(first) + value;
}
