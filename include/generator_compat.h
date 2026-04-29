#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

//EDIT
typedef uint64_t size_t;
typedef struct SYSTEMTIME;
struct APP_LOCAL_DEVICE_ID {

};

#ifndef __declspec
#define __declspec(x)
#endif

#ifndef __cdecl
#define __cdecl
#endif

#ifndef __stdcall
#define __stdcall
#endif

#ifndef __fastcall
#define __fastcall
#endif

#ifndef __thiscall
#define __thiscall
#endif

#ifndef CALLBACK
#define CALLBACK __stdcall
#endif

#ifndef WINAPI
#define WINAPI __stdcall
#endif

#ifndef STDMETHODCALLTYPE
#define STDMETHODCALLTYPE __stdcall
#endif

#ifndef STDAPIVCALLTYPE
#define STDAPIVCALLTYPE __cdecl
#endif

#ifndef EXTERN_C
#define EXTERN_C extern "C"
#endif

typedef int32_t HRESULT;
typedef uint32_t DWORD;
typedef uint32_t ULONG;
typedef int BOOL;
typedef wchar_t WCHAR;
typedef WCHAR* LPWSTR;
typedef const WCHAR* LPCWSTR;
typedef char CHAR;
typedef CHAR* LPSTR;
typedef const CHAR* LPCSTR;
typedef void* HANDLE;

struct GUID
{
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t Data4[8];
};

typedef const GUID& REFGUID;
typedef const GUID& REFIID;
typedef const GUID& REFCLSID;
typedef GUID IID;
typedef GUID CLSID;

struct IUnknown
{
    virtual HRESULT STDMETHODCALLTYPE QueryInterface(REFIID, void**) = 0;
    virtual ULONG STDMETHODCALLTYPE AddRef() = 0;
    virtual ULONG STDMETHODCALLTYPE Release() = 0;
};

const GUID IID_IUnknown = {0x00000000, 0x0000, 0x0000, {0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}};

#ifdef __cplusplus
#define IsEqualGUID(rguid1, rguid2) (!memcmp(&(rguid1), &(rguid2), sizeof(GUID)))
inline int InlineIsEqualGUID(REFGUID rguid1, REFGUID rguid2)
{
   return (((const unsigned int *)&rguid1)[0] == ((const unsigned int *)&rguid2)[0] &&
           ((const unsigned int *)&rguid1)[1] == ((const unsigned int *)&rguid2)[1] &&
           ((const unsigned int *)&rguid1)[2] == ((const unsigned int *)&rguid2)[2] &&
           ((const unsigned int *)&rguid1)[3] == ((const unsigned int *)&rguid2)[3]);
}
#else
#define IsEqualGUID(rguid1, rguid2) (!memcmp(rguid1, rguid2, sizeof(GUID)))
#define InlineIsEqualGUID(rguid1, rguid2)  \
        (((unsigned int *)rguid1)[0] == ((unsigned int *)rguid2)[0] && \
         ((unsigned int *)rguid1)[1] == ((unsigned int *)rguid2)[1] && \
         ((unsigned int *)rguid1)[2] == ((unsigned int *)rguid2)[2] && \
         ((unsigned int *)rguid1)[3] == ((unsigned int *)rguid2)[3])
#endif

#ifndef _HRESULT_TYPEDEF_
#define _HRESULT_TYPEDEF_(_sc) ((HRESULT)_sc)
#endif

#ifndef S_OK
#define S_OK ((HRESULT)0L)
#endif

#ifndef E_NOTIMPL
#define E_NOTIMPL _HRESULT_TYPEDEF_(0x80004001L)
#endif

#ifndef E_NOINTERFACE
#define E_NOINTERFACE _HRESULT_TYPEDEF_(0x80004002L)
#endif

#ifndef E_POINTER
#define E_POINTER _HRESULT_TYPEDEF_(0x80004003L)
#endif

#ifndef E_ABORT
#define E_ABORT _HRESULT_TYPEDEF_(0x80004004L)
#endif

#ifndef E_FAIL
#define E_FAIL _HRESULT_TYPEDEF_(0x80004005L)
#endif

#ifndef E_ACCESSDENIED
#define E_ACCESSDENIED _HRESULT_TYPEDEF_(0x80070005L)
#endif

#ifndef E_HANDLE
#define E_HANDLE _HRESULT_TYPEDEF_(0x80070006L)
#endif

#ifndef E_OUTOFMEMORY
#define E_OUTOFMEMORY _HRESULT_TYPEDEF_(0x8007000EL)
#endif

#ifndef E_INVALIDARG
#define E_INVALIDARG _HRESULT_TYPEDEF_(0x80070057L)
#endif

#ifndef E_BOUNDS
#define E_BOUNDS _HRESULT_TYPEDEF_(0x8000000BL)
#endif

#ifndef E_ILLEGAL_METHOD_CALL
#define E_ILLEGAL_METHOD_CALL _HRESULT_TYPEDEF_(0x8000000EL)
#endif

#ifndef E_PENDING
#define E_PENDING _HRESULT_TYPEDEF_(0x8000000AL)
#endif

#ifndef STDAPI
#define STDAPI EXTERN_C HRESULT STDAPIVCALLTYPE
#endif

#ifndef STDAPI_
#define STDAPI_(type) EXTERN_C type STDAPIVCALLTYPE
#endif

#ifndef DEFINE_ENUM_FLAG_OPERATORS
#define DEFINE_ENUM_FLAG_OPERATORS(T)
#endif

#ifndef DECLSPEC_SELECTANY
#define DECLSPEC_SELECTANY
#endif

#ifndef _Outptr_result_nullonfailure_
#define _Outptr_result_nullonfailure_
#endif

#ifndef _Null_terminated_
#define _Null_terminated_
#endif

#define _In_
#define _In_opt_
#define _In_opt_z_
#define _In_z_
#define _In_reads_(x)
#define _In_reads_bytes_(x)
#define _In_reads_opt_(x)
#define _In_reads_bytes_opt_(x)
#define _In_reads_z_(x)
#define _In_reads_or_z_(x)
#define _In_count_(x)
#define _In_count_opt_(x)
#define _Inout_
#define _Inout_opt_
#define _Inout_updates_(x)
#define _Inout_updates_bytes_(x)
#define _Inout_updates_opt_(x)
#define _Inout_updates_bytes_opt_(x)
#define _Inout_opt_z_
#define _Out_
#define _Out_opt_
#define _Outptr_
#define _Outptr_opt_
#define _Outptr_result_maybenull_
#define _Outptr_result_z_
#define _Outptr_result_buffer_maybenull_(x)
#define _Outptr_result_bytebuffer_maybenull_(x)
// EDIT
#define _Out_writes_bytes_to_opt_(a,b)
#define _Out_writes_bytes_to_(a,b)
#define _Out_writes_opt_z_(x)
// EDIT END
#define _Out_writes_(x)
#define _Out_writes_opt_(x)
#define _Out_writes_bytes_(x)
#define _Out_writes_bytes_opt_(x)
#define _Out_writes_to_(a,b)
#define _Out_writes_to_opt_(a,b)
#define _Out_writes_z_(x)
#define _Out_writes_z_opt_(x)
#define _Out_writes_all_(x)
#define _Out_writes_all_opt_(x)
#define _Out_writes_bytes_all_(x)
#define _Out_writes_bytes_all_opt_(x)
#define _Out_writes_to_ptr_(x)
#define _Out_writes_to_ptr_opt_(x)
#define _Ret_maybenull_
#define _Ret_notnull_
#define _Ret_z_
#define _Check_return_
#define _Success_(x)
#define _Field_z_
#define _Field_size_(x)
#define _Field_size_bytes_(x)
#define _Field_range_(a,b)
#define _COM_Outptr_
#define _In_opt_count_(x)
#define _In_opt_bytecount_(x)
#define _In_opt_z_count_(x)
#define _In_opt_z_count_c_(x)
#define _In_count_c_(x)
#define _In_z_count_(x)
#define _In_z_count_c_(x)
#define _Outptr_result_buffer_(x)
#define _Outptr_result_buffer_all_(x)
#define _Outptr_result_bytebuffer_(x)
#define _Outptr_result_bytebuffer_all_(x)
#define _Outptr_result_maybenull_z_
#define _Outptr_result_buffer_to_(a,b)
#define _Outptr_result_buffer_to_maybenull_(a,b)
#define _Outptr_result_buffer_all_maybenull_(x)
#define _Out_writes_to_ptr_z_(x)
#define _Out_writes_to_ptr_opt_z_(x)
#define _Outptr_result_buffer_to_opt_(a,b)
#define _Outptr_result_bytebuffer_to_(a,b)
#define _Outptr_result_bytebuffer_to_maybenull_(a,b)
#define _Outptr_result_buffer_to_c_(a,b)
#define _In_range_(a,b)
#define _Out_range_(a,b)
#define _Reserved_
#define _Outref_
#define _Outref_result_nullonfailure_
#define _Use_decl_annotations_
#define _Post_writable_byte_size_(x)
#define _Post_readable_byte_size_(x)
#define _Post_invalid_
#define _When_(a,b)
#define _Pre_valid_
#define _Post_valid_
#define _Maybenull_
#define _Writable_bytes_(x)
#define _Readable_bytes_(x)
#define _Frees_ptr_opt_
#define _Inout_updates_z_(x)
#define _Inout_updates_z_opt_(x)
#define _Inout_updates_to_(a,b)
#define _Inout_updates_to_opt_(a,b)
#define _Inout_updates_bytes_to_(a,b)
#define _Inout_updates_bytes_to_opt_(a,b)
#define _Outptr_opt_result_maybenull_
#define _Outptr_result_nullonfailure_z_

#ifndef WINAPI_PARTITION_APP
#define WINAPI_PARTITION_APP 1
#endif

#ifndef WINAPI_PARTITION_SYSTEM
#define WINAPI_PARTITION_SYSTEM 2
#endif

#ifndef WINAPI_PARTITION_GAMES
#define WINAPI_PARTITION_GAMES 4
#endif

#ifndef WINAPI_FAMILY_PARTITION
#define WINAPI_FAMILY_PARTITION(x) 1
#endif

#define SUCCEEDED(x) x == 0
#define FAILED(x) x != 0