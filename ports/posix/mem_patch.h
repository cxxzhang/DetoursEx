extern "C" {

BOOL CodePatch(void *address, const void *buffer, size_t buffer_size);
BOOL CodePatchEx(void *address, const void *buffer, size_t buffer_size, size_t *bytesWritten);

}
