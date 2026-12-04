extern "C" {
long loongPicData;
thread_local long loongPicTls __attribute__((tls_model("initial-exec")));
long loongPicSink(long);

long loongPicGlobal(long value)
{
    return loongPicData + value;
}

long loongPicThread(long value)
{
    return loongPicTls + value;
}

long loongPicTail(long value)
{
    return loongPicSink(value);
}
}
