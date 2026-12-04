extern long mips64_pic_sink(long value);
long mips64_pic_state;

long mips64_pic_update(long value)
{
    long previous = mips64_pic_state;
    mips64_pic_state = mips64_pic_sink(previous + value);
    return previous;
}
