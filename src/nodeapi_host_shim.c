#include "nodeapi-host-bindings.h"

__declspec(dllexport) BOOL WINAPI cno_nodeapi_host_validate(void) {
    HMODULE host = GetModuleHandleW(NULL);
    if (!host) return FALSE;
    for (size_t i = 0; i < CNO_NODEAPI_HOST_BINDING_COUNT; i++) {
        const CnoNodeApiHostBinding *binding = &cno_nodeapi_host_bindings[i];
        *binding->target = GetProcAddress(host, binding->name);
        if (!*binding->target) return FALSE;
    }
    return TRUE;
}
