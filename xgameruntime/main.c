/*
 * Xbox Game runtime Library
 * 
 * Written by Weather
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include <initguid.h>
#include <combaseapi.h>
#include <io.h>
#include <stdio.h>

HRESULT WINAPI DllCanUnloadNow(void)
{
    return S_OK;
}

BOOL WINAPI DllMain( HINSTANCE hinst, DWORD reason, void *reserved )
{
    // TRACE("inst %p, reason %lu, reserved %p.\n", hinst, reason, reserved);
    return TRUE;
}

struct INITIALIZE_OPTIONS {};

HRESULT WINAPI InitializeApiImplEx2( ULONG gdkVer, ULONG gsVer, CHAR mode, struct INITIALIZE_OPTIONS *options )
{
    return S_OK;
}

HRESULT WINAPI InitializeApiImplEx( ULONG gdkVer, ULONG gsVer, CHAR mode )
{
    return S_OK;
}

HRESULT WINAPI InitializeApiImpl( ULONG gdkVer, ULONG gsVer )
{
    return S_OK;
}

struct FakeInterface {
    const void** vtable;
    volatile LONG refCount;
    GUID runtimeClassId;
    IID iid;
};

HRESULT STDMETHODCALLTYPE QueryInterface(struct FakeInterface* self, REFIID iid, void** object) {
    if (!object) {
        return E_POINTER;
    }
    if (InlineIsEqualGUID(iid, &IID_IUnknown) || InlineIsEqualGUID(iid, &self->iid)) {
        *object = self;
    } else {
        *object = malloc(sizeof(struct FakeInterface));
        ((struct FakeInterface*)object)->refCount = 0;
        ((struct FakeInterface*)object)->vtable = self->vtable;
        ((struct FakeInterface*)object)->runtimeClassId = self->runtimeClassId;
        ((struct FakeInterface*)object)->iid = *iid;
    }
    InterlockedIncrement(&((struct FakeInterface*)object)->refCount);
    return S_OK;
}

ULONG STDMETHODCALLTYPE AddRef(struct FakeInterface* self) {
    return InterlockedIncrement(&self->refCount);
}

ULONG STDMETHODCALLTYPE Release(struct FakeInterface* self) {
    ULONG refCount = InterlockedDecrement(&self->refCount);
    if (refCount == 0) {
        free(self);
    }
    return refCount;
}

#define GUID_FMT "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}"
#define GUID_PARAM(id) (unsigned int)id->Data1, id->Data2, id->Data3, id->Data4[0], id->Data4[1], id->Data4[2], id->Data4[3], id->Data4[4], id->Data4[5], id->Data4[6], id->Data4[7] 

#define VTABLE(NO) \
void STDMETHODCALLTYPE __padding__ ## NO (struct FakeInterface* self)\
{\
    char buf[512];\
    int len = snprintf(buf, sizeof(buf),\
    "fixme:xgameruntime:__padding__%d " GUID_FMT " (" GUID_FMT " + %d) not implemented, returning E_NOTIMPL.\n",\
    NO,\
    GUID_PARAM((&self->runtimeClassId)),\
    GUID_PARAM((&self->iid)),\
    NO);\
\
if (len > 0)\
    write(2, buf, len < sizeof(buf) ? len : sizeof(buf) - 1);\
\
    return;\
}

#include "vtable.h"

#undef VTABLE

#define VTABLE(NO) __padding__ ## NO ,

const void* vtable[] = {
    QueryInterface,
    AddRef,
    Release,
#include "vtable.h"
    NULL
};

HRESULT WINAPI QueryApiImpl( const GUID *runtimeClassId, REFIID interfaceId, void **out )
{   
    struct FakeInterface *object = malloc(sizeof(struct FakeInterface));
    ((struct FakeInterface*)object)->refCount = 0;
    ((struct FakeInterface*)object)->vtable = vtable;
    ((struct FakeInterface*)object)->runtimeClassId = *runtimeClassId;
    ((struct FakeInterface*)object)->iid = *interfaceId;
    InterlockedIncrement(&((struct FakeInterface*)object)->refCount);
    *out = object;
    return S_OK;
}

HRESULT WINAPI UninitializeApiImpl( void )
{
    return E_NOTIMPL;
}

HRESULT WINAPI XErrorReport( HRESULT status, LPCSTR message )
{
    return E_NOTIMPL;
}

