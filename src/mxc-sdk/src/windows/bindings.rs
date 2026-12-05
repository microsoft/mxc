windows_core::link!("kernel32.dll" "system" fn AllocConsole() -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn AssignProcessToJobObject(hjob : HANDLE, hprocess : HANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn CancelIoEx(hfile : HANDLE, lpoverlapped : LPOVERLAPPED) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn CancelSynchronousIo(hthread : HANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn CloseHandle(hobject : HANDLE) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn CloseTrace(tracehandle : PROCESSTRACE_HANDLE) -> ULONG);
windows_core::link!("ole32.dll" "system" fn CoDecrementMTAUsage(cookie : CO_MTA_USAGE_COOKIE) -> windows_core::HRESULT);
windows_core::link!("ole32.dll" "system" fn CoGetApartmentType(papttype : *mut APTTYPE, paptqualifier : *mut APTTYPEQUALIFIER) -> windows_core::HRESULT);
windows_core::link!("ole32.dll" "system" fn CoIncrementMTAUsage(pcookie : *mut CO_MTA_USAGE_COOKIE) -> windows_core::HRESULT);
windows_core::link!("ole32.dll" "system" fn CoInitializeEx(pvreserved : LPVOID, dwcoinit : DWORD) -> windows_core::HRESULT);
windows_core::link!("ole32.dll" "system" fn CoTaskMemAlloc(cb : SIZE_T) -> LPVOID);
windows_core::link!("ole32.dll" "system" fn CoTaskMemFree(pv : LPVOID));
windows_core::link!("ole32.dll" "system" fn CoUninitialize());
windows_core::link!("api-ms-win-core-handle-l1-1-0.dll" "system" fn CompareObjectHandles(hfirstobjecthandle : HANDLE, hsecondobjecthandle : HANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn CompareStringOrdinal(lpstring1 : LPCWCH, cchcount1 : i32, lpstring2 : LPCWCH, cchcount2 : i32, bignorecase : windows_core::BOOL) -> i32);
windows_core::link!("kernel32.dll" "system" fn ConnectNamedPipe(hnamedpipe : HANDLE, lpoverlapped : LPOVERLAPPED) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn ControlTraceW(traceid : CONTROLTRACE_ID, instancename : windows_core::PCWSTR, properties : PEVENT_TRACE_PROPERTIES, controlcode : ULONG) -> ULONG);
windows_core::link!("advapi32.dll" "system" fn ConvertSidToStringSidW(sid : PSID, stringsid : *mut windows_core::PWSTR) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn ConvertStringSecurityDescriptorToSecurityDescriptorW(stringsecuritydescriptor : windows_core::PCWSTR, stringsdrevision : DWORD, securitydescriptor : *mut PSECURITY_DESCRIPTOR, securitydescriptorsize : PULONG) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn ConvertStringSidToSidW(stringsid : windows_core::PCWSTR, sid : *mut PSID) -> windows_core::BOOL);
windows_core::link!("userenv.dll" "system" fn CreateEnvironmentBlock(lpenvironment : *mut LPVOID, htoken : HANDLE, binherit : windows_core::BOOL) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn CreateEventW(lpeventattributes : LPSECURITY_ATTRIBUTES, bmanualreset : windows_core::BOOL, binitialstate : windows_core::BOOL, lpname : windows_core::PCWSTR) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn CreateFileW(lpfilename : windows_core::PCWSTR, dwdesiredaccess : DWORD, dwsharemode : DWORD, lpsecurityattributes : LPSECURITY_ATTRIBUTES, dwcreationdisposition : DWORD, dwflagsandattributes : DWORD, htemplatefile : HANDLE) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn CreateJobObjectW(lpjobattributes : LPSECURITY_ATTRIBUTES, lpname : windows_core::PCWSTR) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn CreateMutexW(lpmutexattributes : LPSECURITY_ATTRIBUTES, binitialowner : windows_core::BOOL, lpname : windows_core::PCWSTR) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn CreateNamedPipeW(lpname : windows_core::PCWSTR, dwopenmode : DWORD, dwpipemode : DWORD, nmaxinstances : DWORD, noutbuffersize : DWORD, ninbuffersize : DWORD, ndefaulttimeout : DWORD, lpsecurityattributes : LPSECURITY_ATTRIBUTES) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn CreatePipe(hreadpipe : PHANDLE, hwritepipe : PHANDLE, lppipeattributes : LPSECURITY_ATTRIBUTES, nsize : DWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn CreateProcessW(lpapplicationname : windows_core::PCWSTR, lpcommandline : windows_core::PWSTR, lpprocessattributes : LPSECURITY_ATTRIBUTES, lpthreadattributes : LPSECURITY_ATTRIBUTES, binherithandles : windows_core::BOOL, dwcreationflags : DWORD, lpenvironment : LPVOID, lpcurrentdirectory : windows_core::PCWSTR, lpstartupinfo : LPSTARTUPINFOW, lpprocessinformation : LPPROCESS_INFORMATION) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn CreateRestrictedToken(existingtokenhandle : HANDLE, flags : DWORD, disablesidcount : DWORD, sidstodisable : PSID_AND_ATTRIBUTES, deleteprivilegecount : DWORD, privilegestodelete : PLUID_AND_ATTRIBUTES, restrictedsidcount : DWORD, sidstorestrict : PSID_AND_ATTRIBUTES, newtokenhandle : PHANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn CreateThread(lpthreadattributes : LPSECURITY_ATTRIBUTES, dwstacksize : SIZE_T, lpstartaddress : LPTHREAD_START_ROUTINE, lpparameter : LPVOID, dwcreationflags : DWORD, lpthreadid : LPDWORD) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn CreateToolhelp32Snapshot(dwflags : DWORD, th32processid : DWORD) -> HANDLE);
windows_core::link!("advapi32.dll" "system" fn CreateWellKnownSid(wellknownsidtype : WELL_KNOWN_SID_TYPE, domainsid : PSID, psid : PSID, cbsid : *mut DWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn DeleteProcThreadAttributeList(lpattributelist : LPPROC_THREAD_ATTRIBUTE_LIST));
windows_core::link!("api-ms-win-security-base-l1-2-2.dll" "system" fn DeriveCapabilitySidsFromName(capname : windows_core::PCWSTR, capabilitygroupsids : *mut *mut PSID, capabilitygroupsidcount : *mut DWORD, capabilitysids : *mut *mut PSID, capabilitysidcount : *mut DWORD) -> windows_core::BOOL);
windows_core::link!("userenv.dll" "system" fn DestroyEnvironmentBlock(lpenvironment : LPVOID) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn DisconnectNamedPipe(hnamedpipe : HANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn DuplicateHandle(hsourceprocesshandle : HANDLE, hsourcehandle : HANDLE, htargetprocesshandle : HANDLE, lptargethandle : LPHANDLE, dwdesiredaccess : DWORD, binherithandle : windows_core::BOOL, dwoptions : DWORD) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn DuplicateTokenEx(hexistingtoken : HANDLE, dwdesiredaccess : DWORD, lptokenattributes : LPSECURITY_ATTRIBUTES, impersonationlevel : SECURITY_IMPERSONATION_LEVEL, tokentype : TOKEN_TYPE, phnewtoken : PHANDLE) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn EnableTraceEx2(traceid : CONTROLTRACE_ID, providerid : LPCGUID, controlcode : ULONG, level : UCHAR, matchanykeyword : ULONGLONG, matchallkeyword : ULONGLONG, timeout : ULONG, enableparameters : PENABLE_TRACE_PARAMETERS) -> ULONG);
windows_core::link!("advapi32.dll" "system" fn EqualSid(psid1 : PSID, psid2 : PSID) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn FlushFileBuffers(hfile : HANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn FreeConsole() -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GenerateConsoleCtrlEvent(dwctrlevent : DWORD, dwprocessgroupid : DWORD) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn GetAce(pacl : PACL, dwaceindex : DWORD, pace : *mut LPVOID) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn GetAclInformation(pacl : PACL, paclinformation : LPVOID, naclinformationlength : DWORD, dwaclinformationclass : ACL_INFORMATION_CLASS) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetActiveProcessorCount(groupnumber : WORD) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn GetConsoleMode(hconsolehandle : HANDLE, lpmode : LPDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetConsoleScreenBufferInfo(hconsoleoutput : HANDLE, lpconsolescreenbufferinfo : PCONSOLE_SCREEN_BUFFER_INFO) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetCurrentProcess() -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn GetCurrentThread() -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn GetCurrentThreadStackLimits(lowlimit : PULONG_PTR, highlimit : PULONG_PTR));
windows_core::link!("kernel32.dll" "system" fn GetExitCodeProcess(hprocess : HANDLE, lpexitcode : LPDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetFileInformationByHandle(hfile : HANDLE, lpfileinformation : LPBY_HANDLE_FILE_INFORMATION) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetFileInformationByHandleEx(hfile : HANDLE, fileinformationclass : FILE_INFO_BY_HANDLE_CLASS, lpfileinformation : LPVOID, dwbuffersize : DWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetFileType(hfile : HANDLE) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn GetFinalPathNameByHandleW(hfile : HANDLE, lpszfilepath : windows_core::PWSTR, cchfilepath : DWORD, dwflags : DWORD) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn GetHandleInformation(hobject : HANDLE, lpdwflags : LPDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetLastError() -> DWORD);
windows_core::link!("advapi32.dll" "system" fn GetLengthSid(psid : PSID) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn GetLogicalDrives() -> DWORD);
windows_core::link!("kernel32.dll" "system" "K32GetModuleFileNameExW" fn GetModuleFileNameExW(hprocess : HANDLE, hmodule : HMODULE, lpfilename : windows_core::PWSTR, nsize : DWORD) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn GetModuleFileNameW(hmodule : HMODULE, lpfilename : windows_core::PWSTR, nsize : DWORD) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn GetModuleHandleExW(dwflags : DWORD, lpmodulename : windows_core::PCWSTR, phmodule : *mut HMODULE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetModuleHandleW(lpmodulename : windows_core::PCWSTR) -> HMODULE);
windows_core::link!("kernel32.dll" "system" fn GetNamedPipeClientProcessId(pipe : HANDLE, clientprocessid : PULONG) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetNamedPipeServerProcessId(pipe : HANDLE, serverprocessid : PULONG) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn GetNamedSecurityInfoW(pobjectname : windows_core::PCWSTR, objecttype : SE_OBJECT_TYPE, securityinfo : SECURITY_INFORMATION, ppsidowner : *mut PSID, ppsidgroup : *mut PSID, ppdacl : *mut PACL, ppsacl : *mut PACL, ppsecuritydescriptor : *mut PSECURITY_DESCRIPTOR) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn GetProcAddress(hmodule : HMODULE, lpprocname : windows_core::PCSTR) -> FARPROC);
windows_core::link!("kernel32.dll" "system" fn GetProcessTimes(hprocess : HANDLE, lpcreationtime : LPFILETIME, lpexittime : LPFILETIME, lpkerneltime : LPFILETIME, lpusertime : LPFILETIME) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn GetSecurityDescriptorControl(psecuritydescriptor : PSECURITY_DESCRIPTOR, pcontrol : PSECURITY_DESCRIPTOR_CONTROL, lpdwrevision : LPDWORD) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn GetSecurityInfo(handle : HANDLE, objecttype : SE_OBJECT_TYPE, securityinfo : SECURITY_INFORMATION, ppsidowner : *mut PSID, ppsidgroup : *mut PSID, ppdacl : *mut PACL, ppsacl : *mut PACL, ppsecuritydescriptor : *mut PSECURITY_DESCRIPTOR) -> DWORD);
windows_core::link!("advapi32.dll" "system" fn GetSidSubAuthority(psid : PSID, nsubauthority : DWORD) -> PDWORD);
windows_core::link!("advapi32.dll" "system" fn GetSidSubAuthorityCount(psid : PSID) -> PUCHAR);
windows_core::link!("kernel32.dll" "system" fn GetStdHandle(nstdhandle : DWORD) -> HANDLE);
windows_core::link!("kernel32.dll" "system" fn GetSystemDirectoryW(lpbuffer : windows_core::PWSTR, usize : UINT) -> UINT);
windows_core::link!("advapi32.dll" "system" fn GetTokenInformation(tokenhandle : HANDLE, tokeninformationclass : TOKEN_INFORMATION_CLASS, tokeninformation : LPVOID, tokeninformationlength : DWORD, returnlength : PDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GlobalMemoryStatusEx(lpbuffer : LPMEMORYSTATUSEX) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn ImpersonateSelf(impersonationlevel : SECURITY_IMPERSONATION_LEVEL) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn InitializeProcThreadAttributeList(lpattributelist : LPPROC_THREAD_ATTRIBUTE_LIST, dwattributecount : DWORD, dwflags : DWORD, lpsize : PSIZE_T) -> windows_core::BOOL);
windows_core::link!("api-ms-win-core-apiquery-l2-1-0.dll" "system" fn IsApiSetImplemented(contract : windows_core::PCSTR) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn IsTokenRestricted(tokenhandle : HANDLE) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn IsValidSid(psid : PSID) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn LoadLibraryExW(lplibfilename : windows_core::PCWSTR, hfile : HANDLE, dwflags : DWORD) -> HMODULE);
windows_core::link!("kernel32.dll" "system" fn LocalFree(hmem : HLOCAL) -> HLOCAL);
windows_core::link!("kernel32.dll" "system" fn LockFileEx(hfile : HANDLE, dwflags : DWORD, dwreserved : DWORD, nnumberofbytestolocklow : DWORD, nnumberofbytestolockhigh : DWORD, lpoverlapped : LPOVERLAPPED) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn MoveFileExW(lpexistingfilename : windows_core::PCWSTR, lpnewfilename : windows_core::PCWSTR, dwflags : DWORD) -> windows_core::BOOL);
windows_core::link!("ncrypt.dll" "system" fn NCryptDeleteKey(hkey : NCRYPT_KEY_HANDLE, dwflags : DWORD) -> SECURITY_STATUS);
windows_core::link!("kernel32.dll" "system" fn OpenProcess(dwdesiredaccess : DWORD, binherithandle : windows_core::BOOL, dwprocessid : DWORD) -> HANDLE);
windows_core::link!("advapi32.dll" "system" fn OpenProcessToken(processhandle : HANDLE, desiredaccess : DWORD, tokenhandle : PHANDLE) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn OpenThreadToken(threadhandle : HANDLE, desiredaccess : DWORD, openasself : windows_core::BOOL, tokenhandle : PHANDLE) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn OpenTraceW(logfile : PEVENT_TRACE_LOGFILEW) -> PROCESSTRACE_HANDLE);
windows_core::link!("kernel32.dll" "system" fn PeekConsoleInputW(hconsoleinput : HANDLE, lpbuffer : PINPUT_RECORD, nlength : DWORD, lpnumberofeventsread : LPDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn PeekNamedPipe(hnamedpipe : HANDLE, lpbuffer : LPVOID, nbuffersize : DWORD, lpbytesread : LPDWORD, lptotalbytesavail : LPDWORD, lpbytesleftthismessage : LPDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn Process32FirstW(hsnapshot : HANDLE, lppe : LPPROCESSENTRY32W) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn Process32NextW(hsnapshot : HANDLE, lppe : LPPROCESSENTRY32W) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn ProcessTrace(handlearray : *const PROCESSTRACE_HANDLE, handlecount : ULONG, starttime : LPFILETIME, endtime : LPFILETIME) -> ULONG);
windows_core::link!("kernel32.dll" "system" fn QueryDosDeviceW(lpdevicename : windows_core::PCWSTR, lptargetpath : windows_core::PWSTR, ucchmax : DWORD) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn QueryFullProcessImageNameW(hprocess : HANDLE, dwflags : DWORD, lpexename : windows_core::PWSTR, lpdwsize : PDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn QueryInformationJobObject(hjob : HANDLE, jobobjectinformationclass : JOBOBJECTINFOCLASS, lpjobobjectinformation : LPVOID, cbjobobjectinformationlength : DWORD, lpreturnlength : LPDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn ReadConsoleInputW(hconsoleinput : HANDLE, lpbuffer : PINPUT_RECORD, nlength : DWORD, lpnumberofeventsread : LPDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn ReadConsoleW(hconsoleinput : HANDLE, lpbuffer : LPVOID, nnumberofcharstoread : DWORD, lpnumberofcharsread : LPDWORD, pinputcontrol : PCONSOLE_READCONSOLE_CONTROL) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn ReadFile(hfile : HANDLE, lpbuffer : LPVOID, nnumberofbytestoread : DWORD, lpnumberofbytesread : LPDWORD, lpoverlapped : LPOVERLAPPED) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn ReleaseMutex(hmutex : HANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn ResetEvent(hevent : HANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn ResumeThread(hthread : HANDLE) -> DWORD);
windows_core::link!("advapi32.dll" "system" fn RevertToSelf() -> windows_core::BOOL);
windows_core::link!("shell32.dll" "system" fn SHGetKnownFolderPath(rfid : *const KNOWNFOLDERID, dwflags : DWORD, htoken : HANDLE, ppszpath : *mut windows_core::PWSTR) -> windows_core::HRESULT);
windows_core::link!("kernel32.dll" "system" fn SetConsoleCtrlHandler(handlerroutine : PHANDLER_ROUTINE, add : windows_core::BOOL) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn SetConsoleMode(hconsolehandle : HANDLE, dwmode : DWORD) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn SetEntriesInAclW(ccountofexplicitentries : ULONG, plistofexplicitentries : PEXPLICIT_ACCESS_W, oldacl : PACL, newacl : *mut PACL) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn SetEvent(hevent : HANDLE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn SetHandleInformation(hobject : HANDLE, dwmask : DWORD, dwflags : DWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn SetInformationJobObject(hjob : HANDLE, jobobjectinformationclass : JOBOBJECTINFOCLASS, lpjobobjectinformation : LPVOID, cbjobobjectinformationlength : DWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn SetLastError(dwerrcode : DWORD));
windows_core::link!("advapi32.dll" "system" fn SetNamedSecurityInfoW(pobjectname : windows_core::PCWSTR, objecttype : SE_OBJECT_TYPE, securityinfo : SECURITY_INFORMATION, psidowner : PSID, psidgroup : PSID, pdacl : PACL, psacl : PACL) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn SetStdHandle(nstdhandle : DWORD, hhandle : HANDLE) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn SetThreadToken(thread : PHANDLE, token : HANDLE) -> windows_core::BOOL);
windows_core::link!("advapi32.dll" "system" fn StartTraceW(traceid : *mut CONTROLTRACE_ID, instancename : windows_core::PCWSTR, properties : PEVENT_TRACE_PROPERTIES) -> ULONG);
windows_core::link!("tdh.dll" "system" fn TdhGetEventInformation(event : PEVENT_RECORD, tdhcontextcount : ULONG, tdhcontext : PTDH_CONTEXT, buffer : PTRACE_EVENT_INFO, buffersize : PULONG) -> TDHSTATUS);
windows_core::link!("kernel32.dll" "system" fn TerminateJobObject(hjob : HANDLE, uexitcode : UINT) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn TerminateProcess(hprocess : HANDLE, uexitcode : UINT) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn UpdateProcThreadAttribute(lpattributelist : LPPROC_THREAD_ATTRIBUTE_LIST, dwflags : DWORD, attribute : DWORD_PTR, lpvalue : PVOID, cbsize : SIZE_T, lppreviousvalue : PVOID, lpreturnsize : PSIZE_T) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn WaitForMultipleObjects(ncount : DWORD, lphandles : *const HANDLE, bwaitall : windows_core::BOOL, dwmilliseconds : DWORD) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn WaitForSingleObject(hhandle : HANDLE, dwmilliseconds : DWORD) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn WriteConsoleInputW(hconsoleinput : HANDLE, lpbuffer : *const INPUT_RECORD, nlength : DWORD, lpnumberofeventswritten : LPDWORD) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn WriteFile(hfile : HANDLE, lpbuffer : LPCVOID, nnumberofbytestowrite : DWORD, lpnumberofbyteswritten : LPDWORD, lpoverlapped : LPOVERLAPPED) -> windows_core::BOOL);
windows_core::link!("ws2_32.dll" "system" fn setsockopt(s : SOCKET, level : i32, optname : i32, optval : *const i8, optlen : i32) -> i32);
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ACCESS_ALLOWED_ACE {
    pub Header: ACE_HEADER,
    pub Mask: ACCESS_MASK,
    pub SidStart: DWORD,
}
pub type ACCESS_MASK = u32;
pub type ACCESS_MODE = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ACE_HEADER {
    pub AceType: BYTE,
    pub AceFlags: BYTE,
    pub AceSize: WORD,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ACL {
    pub AclRevision: BYTE,
    pub Sbz1: BYTE,
    pub AclSize: WORD,
    pub AceCount: WORD,
    pub Sbz2: WORD,
}
pub type ACL_INFORMATION_CLASS = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ACL_SIZE_INFORMATION {
    pub AceCount: DWORD,
    pub AclBytesInUse: DWORD,
    pub AclBytesFree: DWORD,
}
pub const ALL_PROCESSOR_GROUPS: i32 = 65535;
pub type APTTYPE = i32;
pub type APTTYPEQUALIFIER = i32;
pub const APTTYPEQUALIFIER_APPLICATION_STA: APTTYPEQUALIFIER = 6;
pub const APTTYPEQUALIFIER_IMPLICIT_MTA: APTTYPEQUALIFIER = 1;
pub const APTTYPEQUALIFIER_NA_ON_IMPLICIT_MTA: APTTYPEQUALIFIER = 4;
pub const APTTYPEQUALIFIER_NA_ON_MAINSTA: APTTYPEQUALIFIER = 5;
pub const APTTYPEQUALIFIER_NA_ON_MTA: APTTYPEQUALIFIER = 2;
pub const APTTYPEQUALIFIER_NA_ON_STA: APTTYPEQUALIFIER = 3;
pub const APTTYPEQUALIFIER_NONE: APTTYPEQUALIFIER = 0;
pub const APTTYPEQUALIFIER_RESERVED_1: APTTYPEQUALIFIER = 7;
pub const APTTYPE_CURRENT: APTTYPE = -1;
pub const APTTYPE_MAINSTA: APTTYPE = 3;
pub const APTTYPE_MTA: APTTYPE = 1;
pub const APTTYPE_NA: APTTYPE = 2;
pub const APTTYPE_STA: APTTYPE = 0;
pub const AclSizeInformation: ACL_INFORMATION_CLASS = 2;
pub type BYTE = u8;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BY_HANDLE_FILE_INFORMATION {
    pub dwFileAttributes: DWORD,
    pub ftCreationTime: FILETIME,
    pub ftLastAccessTime: FILETIME,
    pub ftLastWriteTime: FILETIME,
    pub dwVolumeSerialNumber: DWORD,
    pub nFileSizeHigh: DWORD,
    pub nFileSizeLow: DWORD,
    pub nNumberOfLinks: DWORD,
    pub nFileIndexHigh: DWORD,
    pub nFileIndexLow: DWORD,
}
pub type CHAR = i8;
pub const CLASS_E_CLASSNOTAVAILABLE: windows_core::HRESULT =
    windows_core::HRESULT(0x80040111_u32 as _);
pub type COINIT = i32;
pub const COINIT_APARTMENTTHREADED: COINIT = 2;
pub const COINIT_MULTITHREADED: COINIT = 0;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CONSOLE_READCONSOLE_CONTROL {
    pub nLength: ULONG,
    pub nInitialChars: ULONG,
    pub dwCtrlWakeupMask: ULONG,
    pub dwControlKeyState: ULONG,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CONSOLE_SCREEN_BUFFER_INFO {
    pub dwSize: COORD,
    pub dwCursorPosition: COORD,
    pub wAttributes: WORD,
    pub srWindow: SMALL_RECT,
    pub dwMaximumWindowSize: COORD,
}
pub const CONTAINER_INHERIT_ACE: i32 = 2;
pub type CONTROLTRACE_ID = u64;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct COORD {
    pub X: SHORT,
    pub Y: SHORT,
}
pub type CO_MTA_USAGE_COOKIE = *mut CO_MTA_USAGE_COOKIE__;
#[repr(C, packed(8))]
#[derive(Clone, Copy, Default)]
pub struct CO_MTA_USAGE_COOKIE__ {
    pub unused: i32,
}
pub const CREATE_NEW_CONSOLE: i32 = 16;
pub const CREATE_NEW_PROCESS_GROUP: i32 = 512;
pub const CREATE_NO_WINDOW: i32 = 134217728;
pub const CREATE_SUSPENDED: i32 = 4;
pub const CREATE_UNICODE_ENVIRONMENT: i32 = 1024;
pub const CSTR_EQUAL: i32 = 2;
pub const CTRL_BREAK_EVENT: i32 = 1;
pub const CTRL_CLOSE_EVENT: i32 = 2;
pub const CTRL_C_EVENT: i32 = 0;
pub const CTRL_LOGOFF_EVENT: i32 = 5;
pub const CTRL_SHUTDOWN_EVENT: i32 = 6;
pub const DACL_SECURITY_INFORMATION: i32 = 4;
pub type DECODING_SOURCE = i32;
pub const DISABLE_NEWLINE_AUTO_RETURN: i32 = 8;
pub const DUPLICATE_SAME_ACCESS: i32 = 2;
pub type DWORD = u32;
pub type DWORDLONG = u64;
pub type DWORD_PTR = usize;
pub const ENABLE_ECHO_INPUT: i32 = 4;
pub const ENABLE_LINE_INPUT: i32 = 2;
pub const ENABLE_PROCESSED_INPUT: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ENABLE_TRACE_PARAMETERS {
    pub Version: ULONG,
    pub EnableProperty: ULONG,
    pub ControlFlags: ULONG,
    pub SourceId: windows_core::GUID,
    pub EnableFilterDesc: PEVENT_FILTER_DESCRIPTOR,
    pub FilterDescCount: ULONG,
}
impl Default for ENABLE_TRACE_PARAMETERS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const ENABLE_VIRTUAL_TERMINAL_INPUT: i32 = 512;
pub const ENABLE_VIRTUAL_TERMINAL_PROCESSING: i32 = 4;
pub const ENABLE_WINDOW_INPUT: i32 = 8;
pub const ERROR_ACCESS_DENIED: i32 = 5;
pub const ERROR_ACCESS_DISABLED_BY_POLICY: i32 = 1260;
pub const ERROR_BROKEN_PIPE: i32 = 109;
pub const ERROR_BUSY: i32 = 170;
pub const ERROR_CALL_NOT_IMPLEMENTED: i32 = 120;
pub const ERROR_ENVVAR_NOT_FOUND: i32 = 203;
pub const ERROR_FILE_NOT_FOUND: i32 = 2;
pub const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
pub const ERROR_INVALID_NAME: i32 = 123;
pub const ERROR_INVALID_PARAMETER: i32 = 87;
pub const ERROR_LOCK_VIOLATION: i32 = 33;
pub const ERROR_NOT_FOUND: i32 = 1168;
pub const ERROR_NOT_SUPPORTED: i32 = 50;
pub const ERROR_NO_DATA: i32 = 232;
pub const ERROR_NO_MORE_FILES: i32 = 18;
pub const ERROR_NO_TOKEN: i32 = 1008;
pub const ERROR_OPERATION_ABORTED: i32 = 995;
pub const ERROR_PATH_NOT_FOUND: i32 = 3;
pub const ERROR_PIPE_CONNECTED: i32 = 535;
pub const ERROR_RETRY: i32 = 1237;
pub const ERROR_SHARING_VIOLATION: i32 = 32;
pub const ERROR_SUCCESS: i32 = 0;
pub const ERROR_WRITE_PROTECT: i32 = 19;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ETW_BUFFER_CONTEXT {
    pub Anonymous: ETW_BUFFER_CONTEXT_0,
    pub LoggerId: USHORT,
}
impl Default for ETW_BUFFER_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union ETW_BUFFER_CONTEXT_0 {
    pub Anonymous: ETW_BUFFER_CONTEXT_0_0,
    pub ProcessorIndex: USHORT,
}
impl Default for ETW_BUFFER_CONTEXT_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ETW_BUFFER_CONTEXT_0_0 {
    pub ProcessorNumber: UCHAR,
    pub Alignment: UCHAR,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_DESCRIPTOR {
    pub Id: USHORT,
    pub Version: UCHAR,
    pub Channel: UCHAR,
    pub Level: UCHAR,
    pub Opcode: UCHAR,
    pub Task: USHORT,
    pub Keyword: ULONGLONG,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_FILTER_DESCRIPTOR {
    pub Ptr: ULONGLONG,
    pub Size: ULONG,
    pub Type: ULONG,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_HEADER {
    pub Size: USHORT,
    pub HeaderType: USHORT,
    pub Flags: USHORT,
    pub EventProperty: USHORT,
    pub ThreadId: ULONG,
    pub ProcessId: ULONG,
    pub TimeStamp: LARGE_INTEGER,
    pub ProviderId: windows_core::GUID,
    pub EventDescriptor: EVENT_DESCRIPTOR,
    pub Anonymous: EVENT_HEADER_0,
    pub ActivityId: windows_core::GUID,
}
impl Default for EVENT_HEADER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_HEADER_0 {
    pub Anonymous: EVENT_HEADER_0_0,
    pub ProcessorTime: ULONG64,
}
impl Default for EVENT_HEADER_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_HEADER_0_0 {
    pub KernelTime: ULONG,
    pub UserTime: ULONG,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_HEADER_EXTENDED_DATA_ITEM {
    pub Reserved1: USHORT,
    pub ExtType: USHORT,
    pub Anonymous: EVENT_HEADER_EXTENDED_DATA_ITEM_0,
    pub DataSize: USHORT,
    pub DataPtr: ULONGLONG,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_HEADER_EXTENDED_DATA_ITEM_0 {
    pub _bitfield: u16,
}
impl EVENT_HEADER_EXTENDED_DATA_ITEM_0 {
    pub fn Linkage(&self) -> USHORT {
        (self._bitfield) & 1
    }
    pub fn set_Linkage(&mut self, value: USHORT) {
        self._bitfield = (self._bitfield & !1) | (value & 1);
    }
    pub fn Reserved2(&self) -> USHORT {
        self._bitfield >> 1
    }
    pub fn set_Reserved2(&mut self, value: USHORT) {
        self._bitfield = (self._bitfield & !(32767 << 1)) | ((value & 32767) << 1);
    }
}
pub const EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL: i32 = 11;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_PROPERTY_INFO {
    pub Flags: PROPERTY_FLAGS,
    pub NameOffset: ULONG,
    pub Anonymous: EVENT_PROPERTY_INFO_0,
    pub Anonymous2: EVENT_PROPERTY_INFO_1,
    pub Anonymous3: EVENT_PROPERTY_INFO_2,
    pub Anonymous4: EVENT_PROPERTY_INFO_3,
}
impl Default for EVENT_PROPERTY_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_PROPERTY_INFO_0 {
    pub nonStructType: EVENT_PROPERTY_INFO_0__nonStructType,
    pub structType: EVENT_PROPERTY_INFO_0__structType,
    pub customSchemaType: EVENT_PROPERTY_INFO_0__customSchemaType,
}
impl Default for EVENT_PROPERTY_INFO_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_PROPERTY_INFO_0__customSchemaType {
    pub InType: USHORT,
    pub OutType: USHORT,
    pub CustomSchemaOffset: ULONG,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_PROPERTY_INFO_0__nonStructType {
    pub InType: USHORT,
    pub OutType: USHORT,
    pub MapNameOffset: ULONG,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_PROPERTY_INFO_0__structType {
    pub StructStartIndex: USHORT,
    pub NumOfStructMembers: USHORT,
    pub padding: ULONG,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_PROPERTY_INFO_1 {
    pub count: USHORT,
    pub countPropertyIndex: USHORT,
}
impl Default for EVENT_PROPERTY_INFO_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_PROPERTY_INFO_2 {
    pub length: USHORT,
    pub lengthPropertyIndex: USHORT,
}
impl Default for EVENT_PROPERTY_INFO_2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_PROPERTY_INFO_3 {
    pub Reserved: ULONG,
    pub Anonymous: EVENT_PROPERTY_INFO_3_0,
}
impl Default for EVENT_PROPERTY_INFO_3 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_PROPERTY_INFO_3_0 {
    pub _bitfield: u32,
}
impl EVENT_PROPERTY_INFO_3_0 {
    pub fn Tags(&self) -> ULONG {
        (self._bitfield) & 268435455
    }
    pub fn set_Tags(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !268435455) | (value & 268435455);
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_RECORD {
    pub EventHeader: EVENT_HEADER,
    pub BufferContext: ETW_BUFFER_CONTEXT,
    pub ExtendedDataCount: USHORT,
    pub UserDataLength: USHORT,
    pub ExtendedData: PEVENT_HEADER_EXTENDED_DATA_ITEM,
    pub UserData: PVOID,
    pub UserContext: PVOID,
}
impl Default for EVENT_RECORD {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_TRACE {
    pub Header: EVENT_TRACE_HEADER,
    pub InstanceId: ULONG,
    pub ParentInstanceId: ULONG,
    pub ParentGuid: windows_core::GUID,
    pub MofData: PVOID,
    pub MofLength: ULONG,
    pub Anonymous: EVENT_TRACE_0,
}
impl Default for EVENT_TRACE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_TRACE_0 {
    pub ClientContext: ULONG,
    pub BufferContext: ETW_BUFFER_CONTEXT,
}
impl Default for EVENT_TRACE_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const EVENT_TRACE_CONTROL_STOP: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_TRACE_HEADER {
    pub Size: USHORT,
    pub Anonymous: EVENT_TRACE_HEADER_0,
    pub Anonymous2: EVENT_TRACE_HEADER_1,
    pub ThreadId: ULONG,
    pub ProcessId: ULONG,
    pub TimeStamp: LARGE_INTEGER,
    pub Anonymous3: EVENT_TRACE_HEADER_2,
    pub Anonymous4: EVENT_TRACE_HEADER_3,
}
impl Default for EVENT_TRACE_HEADER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_TRACE_HEADER_0 {
    pub FieldTypeFlags: USHORT,
    pub Anonymous: EVENT_TRACE_HEADER_0_0,
}
impl Default for EVENT_TRACE_HEADER_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_TRACE_HEADER_0_0 {
    pub HeaderType: UCHAR,
    pub MarkerFlags: UCHAR,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_TRACE_HEADER_1 {
    pub Version: ULONG,
    pub Class: EVENT_TRACE_HEADER_1_0,
}
impl Default for EVENT_TRACE_HEADER_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_TRACE_HEADER_1_0 {
    pub Type: UCHAR,
    pub Level: UCHAR,
    pub Version: USHORT,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_TRACE_HEADER_2 {
    pub Guid: windows_core::GUID,
    pub GuidPtr: ULONGLONG,
}
impl Default for EVENT_TRACE_HEADER_2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_TRACE_HEADER_3 {
    pub Anonymous: EVENT_TRACE_HEADER_3_0,
    pub ProcessorTime: ULONG64,
    pub Anonymous2: EVENT_TRACE_HEADER_3_1,
}
impl Default for EVENT_TRACE_HEADER_3 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_TRACE_HEADER_3_0 {
    pub KernelTime: ULONG,
    pub UserTime: ULONG,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct EVENT_TRACE_HEADER_3_1 {
    pub ClientContext: ULONG,
    pub Flags: ULONG,
}
pub type EVENT_TRACE_LOGFILEW = _EVENT_TRACE_LOGFILEW;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct EVENT_TRACE_PROPERTIES {
    pub Wnode: WNODE_HEADER,
    pub BufferSize: ULONG,
    pub MinimumBuffers: ULONG,
    pub MaximumBuffers: ULONG,
    pub MaximumFileSize: ULONG,
    pub LogFileMode: ULONG,
    pub FlushTimer: ULONG,
    pub EnableFlags: ULONG,
    pub Anonymous: EVENT_TRACE_PROPERTIES_0,
    pub NumberOfBuffers: ULONG,
    pub FreeBuffers: ULONG,
    pub EventsLost: ULONG,
    pub BuffersWritten: ULONG,
    pub LogBuffersLost: ULONG,
    pub RealTimeBuffersLost: ULONG,
    pub LoggerThreadId: HANDLE,
    pub LogFileNameOffset: ULONG,
    pub LoggerNameOffset: ULONG,
}
impl Default for EVENT_TRACE_PROPERTIES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union EVENT_TRACE_PROPERTIES_0 {
    pub AgeLimit: LONG,
    pub FlushThreshold: LONG,
}
impl Default for EVENT_TRACE_PROPERTIES_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const EVENT_TRACE_REAL_TIME_MODE: i32 = 256;
pub type EXPLICIT_ACCESS_W = _EXPLICIT_ACCESS_W;
pub const EXTENDED_STARTUPINFO_PRESENT: i32 = 524288;
pub const E_ACCESSDENIED: windows_core::HRESULT = windows_core::HRESULT(0x80070005_u32 as _);
pub const E_FAIL: windows_core::HRESULT = windows_core::HRESULT(0x80004005_u32 as _);
pub const E_INVALIDARG: windows_core::HRESULT = windows_core::HRESULT(0x80070057_u32 as _);
pub const E_NOTIMPL: windows_core::HRESULT = windows_core::HRESULT(0x80004001_u32 as _);
pub const E_UNEXPECTED: windows_core::HRESULT = windows_core::HRESULT(0x8000FFFF_u32 as _);
#[cfg(target_arch = "x86")]
pub type FARPROC = Option<unsafe extern "system" fn() -> i32>;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type FARPROC = Option<unsafe extern "system" fn() -> INT_PTR>;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FILETIME {
    pub dwLowDateTime: DWORD,
    pub dwHighDateTime: DWORD,
}
pub const FILE_ALL_ACCESS: i32 = 2032127;
pub const FILE_ATTRIBUTE_DIRECTORY: i32 = 16;
pub const FILE_ATTRIBUTE_NORMAL: i32 = 128;
pub const FILE_ATTRIBUTE_REPARSE_POINT: i32 = 1024;
pub const FILE_FLAG_BACKUP_SEMANTICS: i32 = 33554432;
pub const FILE_FLAG_FIRST_PIPE_INSTANCE: i32 = 524288;
pub const FILE_FLAG_OPEN_REPARSE_POINT: i32 = 2097152;
pub const FILE_FLAG_WRITE_THROUGH: u32 = 2147483648;
pub const FILE_GENERIC_WRITE: i32 = 1179926;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FILE_ID_128 {
    pub Identifier: [BYTE; 16],
}
impl Default for FILE_ID_128 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FILE_ID_INFO {
    pub VolumeSerialNumber: ULONGLONG,
    pub FileId: FILE_ID_128,
}
pub type FILE_INFO_BY_HANDLE_CLASS = i32;
pub const FILE_LIST_DIRECTORY: i32 = 1;
pub const FILE_NAME_NORMALIZED: i32 = 0;
pub const FILE_READ_ATTRIBUTES: i32 = 128;
pub const FILE_SHARE_DELETE: i32 = 4;
pub const FILE_SHARE_READ: i32 = 1;
pub const FILE_SHARE_WRITE: i32 = 2;
pub const FILE_TYPE_CHAR: i32 = 2;
pub const FILE_TYPE_PIPE: i32 = 3;
pub const FILE_WRITE_ATTRIBUTES: i32 = 256;
pub const FOCUS_EVENT: i32 = 16;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct FOCUS_EVENT_RECORD {
    pub bSetFocus: windows_core::BOOL,
}
pub const FOLDERID_LocalAppData: windows_core::GUID =
    windows_core::GUID::from_u128(0xf1b32785_6fba_4fcf_9d55_7b8e7f157091);
pub const FileIdInfo: FILE_INFO_BY_HANDLE_CLASS = 18;
pub const GENERIC_READ: u32 = 2147483648;
pub const GENERIC_WRITE: i32 = 1073741824;
pub const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: i32 = 4;
pub const GET_MODULE_HANDLE_EX_FLAG_PIN: i32 = 1;
pub const GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT: i32 = 2;
pub const GRANT_ACCESS: ACCESS_MODE = 1;
pub type HANDLE = *mut core::ffi::c_void;
pub const HANDLE_FLAG_INHERIT: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HINSTANCE__ {
    pub unused: i32,
}
pub type HLOCAL = *mut core::ffi::c_void;
pub type HMODULE = *mut HINSTANCE__;
pub type HWND = *mut HWND__;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HWND__ {
    pub unused: i32,
}
pub const INFINITE: u32 = 4294967295;
pub const INHERITED_ACE: i32 = 16;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct INPUT_RECORD {
    pub EventType: WORD,
    pub Event: INPUT_RECORD_0,
}
impl Default for INPUT_RECORD {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union INPUT_RECORD_0 {
    pub KeyEvent: KEY_EVENT_RECORD,
    pub MouseEvent: MOUSE_EVENT_RECORD,
    pub WindowBufferSizeEvent: WINDOW_BUFFER_SIZE_RECORD,
    pub MenuEvent: MENU_EVENT_RECORD,
    pub FocusEvent: FOCUS_EVENT_RECORD,
}
impl Default for INPUT_RECORD_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type INT_PTR = isize;
pub const INVALID_HANDLE_VALUE: HANDLE = -1 as _;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IO_COUNTERS {
    pub ReadOperationCount: ULONGLONG,
    pub WriteOperationCount: ULONGLONG,
    pub OtherOperationCount: ULONGLONG,
    pub ReadTransferCount: ULONGLONG,
    pub WriteTransferCount: ULONGLONG,
    pub OtherTransferCount: ULONGLONG,
}
pub type JOBOBJECTINFOCLASS = i32;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct JOBOBJECT_BASIC_ACCOUNTING_INFORMATION {
    pub TotalUserTime: LARGE_INTEGER,
    pub TotalKernelTime: LARGE_INTEGER,
    pub ThisPeriodTotalUserTime: LARGE_INTEGER,
    pub ThisPeriodTotalKernelTime: LARGE_INTEGER,
    pub TotalPageFaultCount: DWORD,
    pub TotalProcesses: DWORD,
    pub ActiveProcesses: DWORD,
    pub TotalTerminatedProcesses: DWORD,
}
impl Default for JOBOBJECT_BASIC_ACCOUNTING_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    pub PerProcessUserTimeLimit: LARGE_INTEGER,
    pub PerJobUserTimeLimit: LARGE_INTEGER,
    pub LimitFlags: DWORD,
    pub MinimumWorkingSetSize: SIZE_T,
    pub MaximumWorkingSetSize: SIZE_T,
    pub ActiveProcessLimit: DWORD,
    pub Affinity: ULONG_PTR,
    pub PriorityClass: DWORD,
    pub SchedulingClass: DWORD,
}
impl Default for JOBOBJECT_BASIC_LIMIT_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JOBOBJECT_BASIC_UI_RESTRICTIONS {
    pub UIRestrictionsClass: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    pub BasicLimitInformation: JOBOBJECT_BASIC_LIMIT_INFORMATION,
    pub IoInfo: IO_COUNTERS,
    pub ProcessMemoryLimit: SIZE_T,
    pub JobMemoryLimit: SIZE_T,
    pub PeakProcessMemoryUsed: SIZE_T,
    pub PeakJobMemoryUsed: SIZE_T,
}
impl Default for JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: i32 = 8192;
pub const JOB_OBJECT_UILIMIT_DESKTOP: i32 = 64;
pub const JOB_OBJECT_UILIMIT_DISPLAYSETTINGS: i32 = 16;
pub const JOB_OBJECT_UILIMIT_EXITWINDOWS: i32 = 128;
pub const JOB_OBJECT_UILIMIT_GLOBALATOMS: i32 = 32;
pub const JOB_OBJECT_UILIMIT_HANDLES: i32 = 1;
pub const JOB_OBJECT_UILIMIT_IME: i32 = 256;
pub const JOB_OBJECT_UILIMIT_READCLIPBOARD: i32 = 2;
pub const JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS: i32 = 8;
pub const JOB_OBJECT_UILIMIT_WRITECLIPBOARD: i32 = 4;
pub const JobObjectBasicAccountingInformation: JOBOBJECTINFOCLASS = 1;
pub const JobObjectBasicUIRestrictions: JOBOBJECTINFOCLASS = 4;
pub const JobObjectExtendedLimitInformation: JOBOBJECTINFOCLASS = 9;
pub const KEY_EVENT: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KEY_EVENT_RECORD {
    pub bKeyDown: windows_core::BOOL,
    pub wRepeatCount: WORD,
    pub wVirtualKeyCode: WORD,
    pub wVirtualScanCode: WORD,
    pub uChar: KEY_EVENT_RECORD_0,
    pub dwControlKeyState: DWORD,
}
impl Default for KEY_EVENT_RECORD {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union KEY_EVENT_RECORD_0 {
    pub UnicodeChar: WCHAR,
    pub AsciiChar: CHAR,
}
impl Default for KEY_EVENT_RECORD_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const KF_FLAG_DEFAULT: KNOWN_FOLDER_FLAG = 0;
pub type KNOWNFOLDERID = windows_core::GUID;
pub type KNOWN_FOLDER_FLAG = i32;
#[repr(C)]
#[derive(Clone, Copy)]
pub union LARGE_INTEGER {
    pub Anonymous: LARGE_INTEGER_0,
    pub u: LARGE_INTEGER_1,
    pub QuadPart: LONGLONG,
}
impl Default for LARGE_INTEGER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LARGE_INTEGER_0 {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LARGE_INTEGER_1 {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
pub const LEFT_CTRL_PRESSED: i32 = 8;
pub const LOAD_LIBRARY_SEARCH_SYSTEM32: i32 = 2048;
pub const LOCKFILE_EXCLUSIVE_LOCK: i32 = 2;
pub const LOCKFILE_FAIL_IMMEDIATELY: i32 = 1;
pub type LONG = i32;
pub type LONGLONG = i64;
pub type LPBYTE = *mut u8;
pub type LPBY_HANDLE_FILE_INFORMATION = *mut BY_HANDLE_FILE_INFORMATION;
pub type LPCGUID = *const windows_core::GUID;
pub type LPCVOID = *const core::ffi::c_void;
pub type LPCWCH = *const u16;
pub type LPDWORD = *mut u32;
pub type LPFILETIME = *mut FILETIME;
pub type LPHANDLE = *mut *mut core::ffi::c_void;
pub type LPMEMORYSTATUSEX = *mut MEMORYSTATUSEX;
pub type LPOVERLAPPED = *mut OVERLAPPED;
pub type LPPROCESSENTRY32W = *mut PROCESSENTRY32W;
pub type LPPROCESS_INFORMATION = *mut PROCESS_INFORMATION;
pub type LPPROC_THREAD_ATTRIBUTE_LIST = *mut _PROC_THREAD_ATTRIBUTE_LIST;
pub type LPSECURITY_ATTRIBUTES = *mut SECURITY_ATTRIBUTES;
pub type LPSTARTUPINFOW = *mut STARTUPINFOW;
pub type LPTHREAD_START_ROUTINE =
    Option<unsafe extern "system" fn(lpthreadparameter: LPVOID) -> DWORD>;
pub type LPVOID = *mut core::ffi::c_void;
pub type LPWCH = *mut u16;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LUID {
    pub LowPart: DWORD,
    pub HighPart: LONG,
}
#[repr(C, packed(4))]
#[derive(Clone, Copy, Default)]
pub struct LUID_AND_ATTRIBUTES {
    pub Luid: LUID,
    pub Attributes: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MEMORYSTATUSEX {
    pub dwLength: DWORD,
    pub dwMemoryLoad: DWORD,
    pub ullTotalPhys: DWORDLONG,
    pub ullAvailPhys: DWORDLONG,
    pub ullTotalPageFile: DWORDLONG,
    pub ullAvailPageFile: DWORDLONG,
    pub ullTotalVirtual: DWORDLONG,
    pub ullAvailVirtual: DWORDLONG,
    pub ullAvailExtendedVirtual: DWORDLONG,
}
pub const MENU_EVENT: i32 = 8;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MENU_EVENT_RECORD {
    pub dwCommandId: UINT,
}
pub const MOUSE_EVENT: i32 = 2;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MOUSE_EVENT_RECORD {
    pub dwMousePosition: COORD,
    pub dwButtonState: DWORD,
    pub dwControlKeyState: DWORD,
    pub dwEventFlags: DWORD,
}
pub const MOVEFILE_REPLACE_EXISTING: i32 = 1;
pub const MOVEFILE_WRITE_THROUGH: i32 = 8;
pub type MULTIPLE_TRUSTEE_OPERATION = i32;
pub const MaxTokenInfoClass: TOKEN_INFORMATION_CLASS = 59;
pub type NCRYPT_KEY_HANDLE = usize;
pub const NO_MULTIPLE_TRUSTEE: MULTIPLE_TRUSTEE_OPERATION = 0;
pub const OBJECT_INHERIT_ACE: i32 = 1;
pub const OPEN_EXISTING: i32 = 3;
pub type OSVERSIONINFOW = _OSVERSIONINFOW;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OVERLAPPED {
    pub Internal: ULONG_PTR,
    pub InternalHigh: ULONG_PTR,
    pub Anonymous: OVERLAPPED_0,
    pub hEvent: HANDLE,
}
impl Default for OVERLAPPED {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union OVERLAPPED_0 {
    pub Anonymous: OVERLAPPED_0_0,
    pub Pointer: PVOID,
}
impl Default for OVERLAPPED_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OVERLAPPED_0_0 {
    pub Offset: DWORD,
    pub OffsetHigh: DWORD,
}
pub const OWNER_SECURITY_INFORMATION: i32 = 1;
pub type PACL = *mut ACL;
pub type PCONSOLE_READCONSOLE_CONTROL = *mut CONSOLE_READCONSOLE_CONTROL;
pub type PCONSOLE_SCREEN_BUFFER_INFO = *mut CONSOLE_SCREEN_BUFFER_INFO;
pub type PDWORD = *mut u32;
pub type PENABLE_TRACE_PARAMETERS = *mut ENABLE_TRACE_PARAMETERS;
pub type PEVENT_CALLBACK = Option<unsafe extern "system" fn(pevent: PEVENT_TRACE)>;
pub type PEVENT_FILTER_DESCRIPTOR = *mut EVENT_FILTER_DESCRIPTOR;
pub type PEVENT_HEADER_EXTENDED_DATA_ITEM = *mut EVENT_HEADER_EXTENDED_DATA_ITEM;
pub type PEVENT_RECORD = *mut EVENT_RECORD;
pub type PEVENT_RECORD_CALLBACK = Option<unsafe extern "system" fn(eventrecord: PEVENT_RECORD)>;
pub type PEVENT_TRACE = *mut EVENT_TRACE;
pub type PEVENT_TRACE_BUFFER_CALLBACKW =
    Option<unsafe extern "system" fn(logfile: PEVENT_TRACE_LOGFILEW) -> ULONG>;
pub type PEVENT_TRACE_LOGFILEW = *mut _EVENT_TRACE_LOGFILEW;
pub type PEVENT_TRACE_PROPERTIES = *mut EVENT_TRACE_PROPERTIES;
pub type PEXPLICIT_ACCESS_W = *mut _EXPLICIT_ACCESS_W;
pub type PHANDLE = *mut *mut core::ffi::c_void;
pub type PHANDLER_ROUTINE =
    Option<unsafe extern "system" fn(ctrltype: DWORD) -> windows_core::BOOL>;
pub type PINPUT_RECORD = *mut INPUT_RECORD;
pub const PIPE_ACCESS_DUPLEX: i32 = 3;
pub const PIPE_ACCESS_INBOUND: i32 = 1;
pub const PIPE_READMODE_BYTE: i32 = 0;
pub const PIPE_READMODE_MESSAGE: i32 = 2;
pub const PIPE_TYPE_BYTE: i32 = 0;
pub const PIPE_TYPE_MESSAGE: i32 = 4;
pub const PIPE_UNLIMITED_INSTANCES: i32 = 255;
pub const PIPE_WAIT: i32 = 0;
pub type PLUID_AND_ATTRIBUTES = *mut LUID_AND_ATTRIBUTES;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PROCESSENTRY32W {
    pub dwSize: DWORD,
    pub cntUsage: DWORD,
    pub th32ProcessID: DWORD,
    pub th32DefaultHeapID: ULONG_PTR,
    pub th32ModuleID: DWORD,
    pub cntThreads: DWORD,
    pub th32ParentProcessID: DWORD,
    pub pcPriClassBase: LONG,
    pub dwFlags: DWORD,
    pub szExeFile: [WCHAR; 260],
}
impl Default for PROCESSENTRY32W {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type PROCESSTRACE_HANDLE = u64;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PROCESS_INFORMATION {
    pub hProcess: HANDLE,
    pub hThread: HANDLE,
    pub dwProcessId: DWORD,
    pub dwThreadId: DWORD,
}
impl Default for PROCESS_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const PROCESS_QUERY_LIMITED_INFORMATION: i32 = 4096;
pub const PROCESS_SET_QUOTA: i32 = 256;
pub const PROCESS_TERMINATE: i32 = 1;
pub const PROCESS_TRACE_MODE_EVENT_RECORD: i32 = 268435456;
pub const PROCESS_TRACE_MODE_REAL_TIME: i32 = 256;
pub const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: i32 = 131074;
pub const PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY: i32 = 131079;
pub type PROPERTY_FLAGS = i32;
pub const PROTECTED_DACL_SECURITY_INFORMATION: u32 = 2147483648;
pub type PSECURITY_DESCRIPTOR = *mut core::ffi::c_void;
pub type PSECURITY_DESCRIPTOR_CONTROL = *mut u16;
pub type PSID = *mut core::ffi::c_void;
pub type PSID_AND_ATTRIBUTES = *mut SID_AND_ATTRIBUTES;
pub type PSIZE_T = *mut ULONG_PTR;
pub type PTDH_CONTEXT = *mut TDH_CONTEXT;
pub type PTRACE_EVENT_INFO = *mut TRACE_EVENT_INFO;
pub type PUCHAR = *mut u8;
pub type PULONG = *mut u32;
#[cfg(target_arch = "x86")]
pub type PULONG_PTR = *mut u32;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub type PULONG_PTR = *mut u64;
pub type PVOID = *mut core::ffi::c_void;
pub const READ_CONTROL: i32 = 131072;
pub const REGDB_E_CLASSNOTREG: windows_core::HRESULT = windows_core::HRESULT(0x80040154_u32 as _);
pub const SDDL_REVISION_1: i32 = 1;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SECURITY_ATTRIBUTES {
    pub nLength: DWORD,
    pub lpSecurityDescriptor: LPVOID,
    pub bInheritHandle: windows_core::BOOL,
}
impl Default for SECURITY_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type SECURITY_IMPERSONATION_LEVEL = i32;
pub type SECURITY_INFORMATION = u32;
pub const SECURITY_MANDATORY_HIGH_RID: i32 = 12288;
#[cfg(target_arch = "x86")]
pub const SECURITY_MAX_SID_SIZE: u32 = 68;
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm64ec",
    target_arch = "x86_64"
))]
pub const SECURITY_MAX_SID_SIZE: u64 = 68;
pub type SECURITY_STATUS = i32;
pub const SE_DACL_PROTECTED: i32 = 4096;
pub const SE_FILE_OBJECT: SE_OBJECT_TYPE = 1;
pub type SE_OBJECT_TYPE = i32;
pub type SHORT = i16;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SID_AND_ATTRIBUTES {
    pub Sid: PSID,
    pub Attributes: DWORD,
}
impl Default for SID_AND_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type SIZE_T = usize;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SMALL_RECT {
    pub Left: SHORT,
    pub Top: SHORT,
    pub Right: SHORT,
    pub Bottom: SHORT,
}
pub type SOCKET = usize;
pub const SOL_SOCKET: i32 = 65535;
pub const SO_RCVBUF: i32 = 4098;
pub const STARTF_USESHOWWINDOW: i32 = 1;
pub const STARTF_USESTDHANDLES: i32 = 256;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct STARTUPINFOEXW {
    pub StartupInfo: STARTUPINFOW,
    pub lpAttributeList: LPPROC_THREAD_ATTRIBUTE_LIST,
}
impl Default for STARTUPINFOEXW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct STARTUPINFOW {
    pub cb: DWORD,
    pub lpReserved: windows_core::PWSTR,
    pub lpDesktop: windows_core::PWSTR,
    pub lpTitle: windows_core::PWSTR,
    pub dwX: DWORD,
    pub dwY: DWORD,
    pub dwXSize: DWORD,
    pub dwYSize: DWORD,
    pub dwXCountChars: DWORD,
    pub dwYCountChars: DWORD,
    pub dwFillAttribute: DWORD,
    pub dwFlags: DWORD,
    pub wShowWindow: WORD,
    pub cbReserved2: WORD,
    pub lpReserved2: LPBYTE,
    pub hStdInput: HANDLE,
    pub hStdOutput: HANDLE,
    pub hStdError: HANDLE,
}
impl Default for STARTUPINFOW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const STATUS_DLL_INIT_FAILED: windows_core::NTSTATUS =
    windows_core::NTSTATUS(0xC0000142_u32 as _);
pub const STATUS_PENDING: windows_core::NTSTATUS = windows_core::NTSTATUS(0x103_u32 as _);
pub const STD_ERROR_HANDLE: DWORD = 4294967284;
pub const STD_INPUT_HANDLE: DWORD = 4294967286;
pub const STD_OUTPUT_HANDLE: DWORD = 4294967285;
pub const SYNCHRONIZE: i32 = 1048576;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SYSTEMTIME {
    pub wYear: WORD,
    pub wMonth: WORD,
    pub wDayOfWeek: WORD,
    pub wDay: WORD,
    pub wHour: WORD,
    pub wMinute: WORD,
    pub wSecond: WORD,
    pub wMilliseconds: WORD,
}
pub const S_FALSE: windows_core::HRESULT = windows_core::HRESULT(0x1_u32 as _);
pub const S_OK: windows_core::HRESULT = windows_core::HRESULT(0x0_u32 as _);
pub const SecurityAnonymous: SECURITY_IMPERSONATION_LEVEL = 0;
pub const SecurityDelegation: SECURITY_IMPERSONATION_LEVEL = 3;
pub const SecurityIdentification: SECURITY_IMPERSONATION_LEVEL = 1;
pub const SecurityImpersonation: SECURITY_IMPERSONATION_LEVEL = 2;
pub type TDHSTATUS = u32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TDH_CONTEXT {
    pub ParameterValue: ULONGLONG,
    pub ParameterType: TDH_CONTEXT_TYPE,
    pub ParameterSize: ULONG,
}
pub type TDH_CONTEXT_TYPE = i32;
pub type TEMPLATE_FLAGS = i32;
pub const TH32CS_SNAPPROCESS: i32 = 2;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TIME_ZONE_INFORMATION {
    pub Bias: LONG,
    pub StandardName: [WCHAR; 32],
    pub StandardDate: SYSTEMTIME,
    pub StandardBias: LONG,
    pub DaylightName: [WCHAR; 32],
    pub DaylightDate: SYSTEMTIME,
    pub DaylightBias: LONG,
}
impl Default for TIME_ZONE_INFORMATION {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const TOKEN_DUPLICATE: i32 = 2;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TOKEN_ELEVATION {
    pub TokenIsElevated: DWORD,
}
pub const TOKEN_IMPERSONATE: i32 = 4;
pub type TOKEN_INFORMATION_CLASS = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TOKEN_MANDATORY_LABEL {
    pub Label: SID_AND_ATTRIBUTES,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TOKEN_OWNER {
    pub Owner: PSID,
}
impl Default for TOKEN_OWNER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const TOKEN_QUERY: i32 = 8;
pub type TOKEN_TYPE = i32;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TOKEN_USER {
    pub User: SID_AND_ATTRIBUTES,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TRACE_EVENT_INFO {
    pub ProviderGuid: windows_core::GUID,
    pub EventGuid: windows_core::GUID,
    pub EventDescriptor: EVENT_DESCRIPTOR,
    pub DecodingSource: DECODING_SOURCE,
    pub ProviderNameOffset: ULONG,
    pub LevelNameOffset: ULONG,
    pub ChannelNameOffset: ULONG,
    pub KeywordsNameOffset: ULONG,
    pub TaskNameOffset: ULONG,
    pub OpcodeNameOffset: ULONG,
    pub EventMessageOffset: ULONG,
    pub ProviderMessageOffset: ULONG,
    pub BinaryXMLOffset: ULONG,
    pub BinaryXMLSize: ULONG,
    pub Anonymous: TRACE_EVENT_INFO_0,
    pub Anonymous2: TRACE_EVENT_INFO_1,
    pub PropertyCount: ULONG,
    pub TopLevelPropertyCount: ULONG,
    pub Anonymous3: TRACE_EVENT_INFO_2,
    pub EventPropertyInfoArray: [EVENT_PROPERTY_INFO; 1],
}
impl Default for TRACE_EVENT_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union TRACE_EVENT_INFO_0 {
    pub EventNameOffset: ULONG,
    pub ActivityIDNameOffset: ULONG,
}
impl Default for TRACE_EVENT_INFO_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union TRACE_EVENT_INFO_1 {
    pub EventAttributesOffset: ULONG,
    pub RelatedActivityIDNameOffset: ULONG,
}
impl Default for TRACE_EVENT_INFO_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union TRACE_EVENT_INFO_2 {
    pub Flags: TEMPLATE_FLAGS,
    pub Anonymous: TRACE_EVENT_INFO_2_0,
}
impl Default for TRACE_EVENT_INFO_2 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TRACE_EVENT_INFO_2_0 {
    pub _bitfield: u32,
}
impl TRACE_EVENT_INFO_2_0 {
    pub fn Reserved(&self) -> ULONG {
        (self._bitfield) & 15
    }
    pub fn set_Reserved(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !15) | (value & 15);
    }
    pub fn Tags(&self) -> ULONG {
        self._bitfield >> 4
    }
    pub fn set_Tags(&mut self, value: ULONG) {
        self._bitfield = (self._bitfield & !(268435455 << 4)) | ((value & 268435455) << 4);
    }
}
pub const TRACE_LEVEL_VERBOSE: i32 = 5;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TRACE_LOGFILE_HEADER {
    pub BufferSize: ULONG,
    pub Anonymous: TRACE_LOGFILE_HEADER_0,
    pub ProviderVersion: ULONG,
    pub NumberOfProcessors: ULONG,
    pub EndTime: LARGE_INTEGER,
    pub TimerResolution: ULONG,
    pub MaximumFileSize: ULONG,
    pub LogFileMode: ULONG,
    pub BuffersWritten: ULONG,
    pub Anonymous2: TRACE_LOGFILE_HEADER_1,
    pub LoggerName: windows_core::PWSTR,
    pub LogFileName: windows_core::PWSTR,
    pub TimeZone: TIME_ZONE_INFORMATION,
    pub BootTime: LARGE_INTEGER,
    pub PerfFreq: LARGE_INTEGER,
    pub StartTime: LARGE_INTEGER,
    pub ReservedFlags: ULONG,
    pub BuffersLost: ULONG,
}
impl Default for TRACE_LOGFILE_HEADER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union TRACE_LOGFILE_HEADER_0 {
    pub Version: ULONG,
    pub VersionDetail: TRACE_LOGFILE_HEADER_0_0,
}
impl Default for TRACE_LOGFILE_HEADER_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TRACE_LOGFILE_HEADER_0_0 {
    pub MajorVersion: UCHAR,
    pub MinorVersion: UCHAR,
    pub SubVersion: UCHAR,
    pub SubMinorVersion: UCHAR,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union TRACE_LOGFILE_HEADER_1 {
    pub LogInstanceGuid: windows_core::GUID,
    pub Anonymous: TRACE_LOGFILE_HEADER_1_0,
}
impl Default for TRACE_LOGFILE_HEADER_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TRACE_LOGFILE_HEADER_1_0 {
    pub StartBuffers: ULONG,
    pub PointerSize: ULONG,
    pub EventsLost: ULONG,
    pub CpuSpeedInMHz: ULONG,
}
pub type TRUSTEE_FORM = i32;
pub const TRUSTEE_IS_SID: TRUSTEE_FORM = 0;
pub const TRUSTEE_IS_UNKNOWN: TRUSTEE_TYPE = 0;
pub type TRUSTEE_TYPE = i32;
pub type TRUSTEE_W = _TRUSTEE_W;
pub const TokenAccessInformation: TOKEN_INFORMATION_CLASS = 22;
pub const TokenAgentId: TOKEN_INFORMATION_CLASS = 58;
pub const TokenAppContainerNumber: TOKEN_INFORMATION_CLASS = 32;
pub const TokenAppContainerSid: TOKEN_INFORMATION_CLASS = 31;
pub const TokenAppIdentitySid: TOKEN_INFORMATION_CLASS = 54;
pub const TokenAppInstanceSid: TOKEN_INFORMATION_CLASS = 55;
pub const TokenAppSuiteSid: TOKEN_INFORMATION_CLASS = 56;
pub const TokenAuditPolicy: TOKEN_INFORMATION_CLASS = 16;
pub const TokenBnoIsolation: TOKEN_INFORMATION_CLASS = 44;
pub const TokenCapabilities: TOKEN_INFORMATION_CLASS = 30;
pub const TokenChildProcessFlags: TOKEN_INFORMATION_CLASS = 45;
pub const TokenDefaultDacl: TOKEN_INFORMATION_CLASS = 6;
pub const TokenDeviceClaimAttributes: TOKEN_INFORMATION_CLASS = 34;
pub const TokenDeviceGroups: TOKEN_INFORMATION_CLASS = 37;
pub const TokenElevation: TOKEN_INFORMATION_CLASS = 20;
pub const TokenElevationType: TOKEN_INFORMATION_CLASS = 18;
pub const TokenEntitlements: TOKEN_INFORMATION_CLASS = 57;
pub const TokenGroups: TOKEN_INFORMATION_CLASS = 2;
pub const TokenGroupsAndPrivileges: TOKEN_INFORMATION_CLASS = 13;
pub const TokenHasRestrictions: TOKEN_INFORMATION_CLASS = 21;
pub const TokenHasTamperProtection: TOKEN_INFORMATION_CLASS = 53;
pub const TokenImpersonation: TOKEN_TYPE = 2;
pub const TokenImpersonationLevel: TOKEN_INFORMATION_CLASS = 9;
pub const TokenIntegrityLevel: TOKEN_INFORMATION_CLASS = 25;
pub const TokenIsAppContainer: TOKEN_INFORMATION_CLASS = 29;
pub const TokenIsAppSilo: TOKEN_INFORMATION_CLASS = 48;
pub const TokenIsInstaller: TOKEN_INFORMATION_CLASS = 52;
pub const TokenIsLessPrivilegedAppContainer: TOKEN_INFORMATION_CLASS = 46;
pub const TokenIsRestricted: TOKEN_INFORMATION_CLASS = 40;
pub const TokenIsSandboxed: TOKEN_INFORMATION_CLASS = 47;
pub const TokenIsSystemManagedAdmin: TOKEN_INFORMATION_CLASS = 51;
pub const TokenLearningMode: TOKEN_INFORMATION_CLASS = 50;
pub const TokenLinkedToken: TOKEN_INFORMATION_CLASS = 19;
pub const TokenLoggingInformation: TOKEN_INFORMATION_CLASS = 49;
pub const TokenLogonSid: TOKEN_INFORMATION_CLASS = 28;
pub const TokenMandatoryPolicy: TOKEN_INFORMATION_CLASS = 27;
pub const TokenOrigin: TOKEN_INFORMATION_CLASS = 17;
pub const TokenOwner: TOKEN_INFORMATION_CLASS = 4;
pub const TokenPrimaryGroup: TOKEN_INFORMATION_CLASS = 5;
pub const TokenPrivateNameSpace: TOKEN_INFORMATION_CLASS = 42;
pub const TokenPrivileges: TOKEN_INFORMATION_CLASS = 3;
pub const TokenProcessTrustLevel: TOKEN_INFORMATION_CLASS = 41;
pub const TokenRestrictedDeviceClaimAttributes: TOKEN_INFORMATION_CLASS = 36;
pub const TokenRestrictedDeviceGroups: TOKEN_INFORMATION_CLASS = 38;
pub const TokenRestrictedSids: TOKEN_INFORMATION_CLASS = 11;
pub const TokenRestrictedUserClaimAttributes: TOKEN_INFORMATION_CLASS = 35;
pub const TokenSandBoxInert: TOKEN_INFORMATION_CLASS = 15;
pub const TokenSecurityAttributes: TOKEN_INFORMATION_CLASS = 39;
pub const TokenSessionId: TOKEN_INFORMATION_CLASS = 12;
pub const TokenSessionReference: TOKEN_INFORMATION_CLASS = 14;
pub const TokenSingletonAttributes: TOKEN_INFORMATION_CLASS = 43;
pub const TokenSource: TOKEN_INFORMATION_CLASS = 7;
pub const TokenStatistics: TOKEN_INFORMATION_CLASS = 10;
pub const TokenType: TOKEN_INFORMATION_CLASS = 8;
pub const TokenUIAccess: TOKEN_INFORMATION_CLASS = 26;
pub const TokenUser: TOKEN_INFORMATION_CLASS = 1;
pub const TokenUserClaimAttributes: TOKEN_INFORMATION_CLASS = 33;
pub const TokenVirtualizationAllowed: TOKEN_INFORMATION_CLASS = 23;
pub const TokenVirtualizationEnabled: TOKEN_INFORMATION_CLASS = 24;
pub type UCHAR = u8;
pub type UINT = u32;
pub type ULONG = u32;
pub type ULONG64 = u64;
pub type ULONGLONG = u64;
pub type ULONG_PTR = usize;
pub type USHORT = u16;
pub const VOLUME_NAME_DOS: i32 = 0;
pub const WAIT_ABANDONED: windows_core::NTSTATUS = windows_core::NTSTATUS(0x80_u32 as _);
pub const WAIT_FAILED: DWORD = 4294967295;
pub const WAIT_OBJECT_0: windows_core::NTSTATUS = windows_core::NTSTATUS(0x0_u32 as _);
pub const WAIT_TIMEOUT: i32 = 258;
pub type WCHAR = u16;
pub type WELL_KNOWN_SID_TYPE = i32;
pub const WINDOW_BUFFER_SIZE_EVENT: i32 = 4;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WINDOW_BUFFER_SIZE_RECORD {
    pub dwSize: COORD,
}
pub const WNODE_FLAG_TRACED_GUID: i32 = 131072;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WNODE_HEADER {
    pub BufferSize: ULONG,
    pub ProviderId: ULONG,
    pub Anonymous: WNODE_HEADER_0,
    pub Anonymous2: WNODE_HEADER_1,
    pub Guid: windows_core::GUID,
    pub ClientContext: ULONG,
    pub Flags: ULONG,
}
impl Default for WNODE_HEADER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union WNODE_HEADER_0 {
    pub HistoricalContext: ULONG64,
    pub Anonymous: WNODE_HEADER_0_0,
}
impl Default for WNODE_HEADER_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WNODE_HEADER_0_0 {
    pub Version: ULONG,
    pub Linkage: ULONG,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union WNODE_HEADER_1 {
    pub CountLost: ULONG,
    pub KernelHandle: HANDLE,
    pub TimeStamp: LARGE_INTEGER,
}
impl Default for WNODE_HEADER_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type WORD = u16;
pub const WinWorldSid: WELL_KNOWN_SID_TYPE = 1;
#[repr(C)]
#[derive(Clone, Copy)]
pub struct _EVENT_TRACE_LOGFILEW {
    pub LogFileName: windows_core::PWSTR,
    pub LoggerName: windows_core::PWSTR,
    pub CurrentTime: LONGLONG,
    pub BuffersRead: ULONG,
    pub Anonymous: _EVENT_TRACE_LOGFILEW_0,
    pub CurrentEvent: EVENT_TRACE,
    pub LogfileHeader: TRACE_LOGFILE_HEADER,
    pub BufferCallback: PEVENT_TRACE_BUFFER_CALLBACKW,
    pub BufferSize: ULONG,
    pub Filled: ULONG,
    pub EventsLost: ULONG,
    pub Anonymous2: _EVENT_TRACE_LOGFILEW_1,
    pub IsKernelTrace: ULONG,
    pub Context: PVOID,
}
impl Default for _EVENT_TRACE_LOGFILEW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union _EVENT_TRACE_LOGFILEW_0 {
    pub LogFileMode: ULONG,
    pub ProcessTraceMode: ULONG,
}
impl Default for _EVENT_TRACE_LOGFILEW_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union _EVENT_TRACE_LOGFILEW_1 {
    pub EventCallback: PEVENT_CALLBACK,
    pub EventRecordCallback: PEVENT_RECORD_CALLBACK,
}
impl Default for _EVENT_TRACE_LOGFILEW_1 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct _EXPLICIT_ACCESS_W {
    pub grfAccessPermissions: DWORD,
    pub grfAccessMode: ACCESS_MODE,
    pub grfInheritance: DWORD,
    pub Trustee: TRUSTEE_W,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct _OSVERSIONINFOW {
    pub dwOSVersionInfoSize: DWORD,
    pub dwMajorVersion: DWORD,
    pub dwMinorVersion: DWORD,
    pub dwBuildNumber: DWORD,
    pub dwPlatformId: DWORD,
    pub szCSDVersion: [WCHAR; 128],
}
impl Default for _OSVERSIONINFOW {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct _PROC_THREAD_ATTRIBUTE_LIST(pub u8);
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct _TRUSTEE_W {
    pub pMultipleTrustee: *mut Self,
    pub MultipleTrusteeOperation: MULTIPLE_TRUSTEE_OPERATION,
    pub TrusteeForm: TRUSTEE_FORM,
    pub TrusteeType: TRUSTEE_TYPE,
    pub ptstrName: LPWCH,
}
impl Default for _TRUSTEE_W {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
