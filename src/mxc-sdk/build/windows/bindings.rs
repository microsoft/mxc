windows_core::link!("crypt32.dll" "system" fn CertFreeCertificateChain(pchaincontext : PCCERT_CHAIN_CONTEXT));
windows_core::link!("crypt32.dll" "system" fn CertGetCertificateChain(hchainengine : HCERTCHAINENGINE, pcertcontext : PCCERT_CONTEXT, ptime : LPFILETIME, hadditionalstore : HCERTSTORE, pchainpara : PCERT_CHAIN_PARA, dwflags : DWORD, pvreserved : LPVOID, ppchaincontext : *mut PCCERT_CHAIN_CONTEXT) -> windows_core::BOOL);
windows_core::link!("crypt32.dll" "system" fn CertGetNameStringW(pcertcontext : PCCERT_CONTEXT, dwtype : DWORD, dwflags : DWORD, pvtypepara : *const core::ffi::c_void, psznamestring : windows_core::PWSTR, cchnamestring : DWORD) -> DWORD);
windows_core::link!("kernel32.dll" "system" fn FreeLibrary(hlibmodule : HMODULE) -> windows_core::BOOL);
windows_core::link!("kernel32.dll" "system" fn GetProcAddress(hmodule : HMODULE, lpprocname : windows_core::PCSTR) -> FARPROC);
windows_core::link!("kernel32.dll" "system" fn LoadLibraryW(lplibfilename : windows_core::PCWSTR) -> HMODULE);
windows_core::link!("wintrust.dll" "system" fn WTHelperGetProvCertFromChain(psgnr : *mut CRYPT_PROVIDER_SGNR, idxcert : DWORD) -> *mut CRYPT_PROVIDER_CERT);
windows_core::link!("wintrust.dll" "system" fn WTHelperGetProvSignerFromChain(pprovdata : *mut CRYPT_PROVIDER_DATA, idxsigner : DWORD, fcountersigner : windows_core::BOOL, idxcountersigner : DWORD) -> *mut CRYPT_PROVIDER_SGNR);
windows_core::link!("wintrust.dll" "system" fn WTHelperProvDataFromStateData(hstatedata : HANDLE) -> *mut CRYPT_PROVIDER_DATA);
windows_core::link!("wintrust.dll" "system" fn WinVerifyTrust(hwnd : HWND, pgactionid : *mut windows_core::GUID, pwvtdata : LPVOID) -> LONG);
pub type BYTE = u8;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CERT_CHAIN_ELEMENT {
    pub cbSize: DWORD,
    pub pCertContext: PCCERT_CONTEXT,
    pub TrustStatus: CERT_TRUST_STATUS,
    pub pRevocationInfo: PCERT_REVOCATION_INFO,
    pub pIssuanceUsage: PCERT_ENHKEY_USAGE,
    pub pApplicationUsage: PCERT_ENHKEY_USAGE,
    pub pwszExtendedErrorInfo: windows_core::PCWSTR,
}
impl Default for CERT_CHAIN_ELEMENT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CERT_CHAIN_PARA {
    pub cbSize: DWORD,
    pub RequestedUsage: CERT_USAGE_MATCH,
}
pub const CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT: i32 = 1073741824;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CERT_CONTEXT {
    pub dwCertEncodingType: DWORD,
    pub pbCertEncoded: *mut BYTE,
    pub cbCertEncoded: DWORD,
    pub pCertInfo: PCERT_INFO,
    pub hCertStore: HCERTSTORE,
}
impl Default for CERT_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type CERT_ENHKEY_USAGE = _CTL_USAGE;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CERT_EXTENSION {
    pub pszObjId: windows_core::PSTR,
    pub fCritical: windows_core::BOOL,
    pub Value: CRYPT_OBJID_BLOB,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CERT_INFO {
    pub dwVersion: DWORD,
    pub SerialNumber: CRYPT_INTEGER_BLOB,
    pub SignatureAlgorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub Issuer: CERT_NAME_BLOB,
    pub NotBefore: FILETIME,
    pub NotAfter: FILETIME,
    pub Subject: CERT_NAME_BLOB,
    pub SubjectPublicKeyInfo: CERT_PUBLIC_KEY_INFO,
    pub IssuerUniqueId: CRYPT_BIT_BLOB,
    pub SubjectUniqueId: CRYPT_BIT_BLOB,
    pub cExtension: DWORD,
    pub rgExtension: PCERT_EXTENSION,
}
impl Default for CERT_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const CERT_NAME_ATTR_TYPE: i32 = 3;
pub type CERT_NAME_BLOB = _CRYPTOAPI_BLOB;
pub const CERT_NAME_SIMPLE_DISPLAY_TYPE: i32 = 4;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CERT_PUBLIC_KEY_INFO {
    pub Algorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub PublicKey: CRYPT_BIT_BLOB,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CERT_REVOCATION_CRL_INFO {
    pub cbSize: DWORD,
    pub pBaseCrlContext: PCCRL_CONTEXT,
    pub pDeltaCrlContext: PCCRL_CONTEXT,
    pub pCrlEntry: PCRL_ENTRY,
    pub fDeltaCrlEntry: windows_core::BOOL,
}
impl Default for CERT_REVOCATION_CRL_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CERT_REVOCATION_INFO {
    pub cbSize: DWORD,
    pub dwRevocationResult: DWORD,
    pub pszRevocationOid: windows_core::PCSTR,
    pub pvOidSpecificInfo: LPVOID,
    pub fHasFreshnessTime: windows_core::BOOL,
    pub dwFreshnessTime: DWORD,
    pub pCrlInfo: PCERT_REVOCATION_CRL_INFO,
}
impl Default for CERT_REVOCATION_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CERT_SIMPLE_CHAIN {
    pub cbSize: DWORD,
    pub TrustStatus: CERT_TRUST_STATUS,
    pub cElement: DWORD,
    pub rgpElement: *mut PCERT_CHAIN_ELEMENT,
    pub pTrustListInfo: PCERT_TRUST_LIST_INFO,
    pub fHasRevocationFreshnessTime: windows_core::BOOL,
    pub dwRevocationFreshnessTime: DWORD,
}
impl Default for CERT_SIMPLE_CHAIN {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CERT_STRONG_SIGN_PARA {
    pub cbSize: DWORD,
    pub dwInfoChoice: DWORD,
    pub Anonymous: CERT_STRONG_SIGN_PARA_0,
}
impl Default for CERT_STRONG_SIGN_PARA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy)]
pub union CERT_STRONG_SIGN_PARA_0 {
    pub pvInfo: *mut core::ffi::c_void,
    pub pSerializedInfo: PCERT_STRONG_SIGN_SERIALIZED_INFO,
    pub pszOID: windows_core::PSTR,
}
impl Default for CERT_STRONG_SIGN_PARA_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CERT_STRONG_SIGN_SERIALIZED_INFO {
    pub dwFlags: DWORD,
    pub pwszCNGSignHashAlgids: windows_core::PWSTR,
    pub pwszCNGPubKeyMinBitLengths: windows_core::PWSTR,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CERT_TRUST_LIST_INFO {
    pub cbSize: DWORD,
    pub pCtlEntry: PCTL_ENTRY,
    pub pCtlContext: PCCTL_CONTEXT,
}
impl Default for CERT_TRUST_LIST_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CERT_TRUST_STATUS {
    pub dwErrorStatus: DWORD,
    pub dwInfoStatus: DWORD,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CERT_USAGE_MATCH {
    pub dwType: DWORD,
    pub Usage: CERT_ENHKEY_USAGE,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CMSG_SIGNER_INFO {
    pub dwVersion: DWORD,
    pub Issuer: CERT_NAME_BLOB,
    pub SerialNumber: CRYPT_INTEGER_BLOB,
    pub HashAlgorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub HashEncryptionAlgorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub EncryptedHash: CRYPT_DATA_BLOB,
    pub AuthAttrs: CRYPT_ATTRIBUTES,
    pub UnauthAttrs: CRYPT_ATTRIBUTES,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CRL_CONTEXT {
    pub dwCertEncodingType: DWORD,
    pub pbCrlEncoded: *mut BYTE,
    pub cbCrlEncoded: DWORD,
    pub pCrlInfo: PCRL_INFO,
    pub hCertStore: HCERTSTORE,
}
impl Default for CRL_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CRL_ENTRY {
    pub SerialNumber: CRYPT_INTEGER_BLOB,
    pub RevocationDate: FILETIME,
    pub cExtension: DWORD,
    pub rgExtension: PCERT_EXTENSION,
}
impl Default for CRL_ENTRY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CRL_INFO {
    pub dwVersion: DWORD,
    pub SignatureAlgorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub Issuer: CERT_NAME_BLOB,
    pub ThisUpdate: FILETIME,
    pub NextUpdate: FILETIME,
    pub cCRLEntry: DWORD,
    pub rgCRLEntry: PCRL_ENTRY,
    pub cExtension: DWORD,
    pub rgExtension: PCERT_EXTENSION,
}
impl Default for CRL_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct CRYPTCATMEMBER {
    pub cbStruct: DWORD,
    pub pwszReferenceTag: windows_core::PWSTR,
    pub pwszFileName: windows_core::PWSTR,
    pub gSubjectType: windows_core::GUID,
    pub fdwMemberFlags: DWORD,
    pub pIndirectData: *mut SIP_INDIRECT_DATA,
    pub dwCertVersion: DWORD,
    pub dwReserved: DWORD,
    pub hReserved: HANDLE,
    pub sEncodedIndirectData: CRYPT_ATTR_BLOB,
    pub sEncodedMemberInfo: CRYPT_ATTR_BLOB,
}
impl Default for CRYPTCATMEMBER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct CRYPTCATSTORE {
    pub cbStruct: DWORD,
    pub dwPublicVersion: DWORD,
    pub pwszP7File: windows_core::PWSTR,
    pub hProv: HCRYPTPROV,
    pub dwEncodingType: DWORD,
    pub fdwStoreFlags: DWORD,
    pub hReserved: HANDLE,
    pub hAttrs: HANDLE,
    pub hCryptMsg: HCRYPTMSG,
    pub hSorted: HANDLE,
}
impl Default for CRYPTCATSTORE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CRYPT_ALGORITHM_IDENTIFIER {
    pub pszObjId: windows_core::PSTR,
    pub Parameters: CRYPT_OBJID_BLOB,
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CRYPT_ATTRIBUTE {
    pub pszObjId: windows_core::PSTR,
    pub cValue: DWORD,
    pub rgValue: PCRYPT_ATTR_BLOB,
}
impl Default for CRYPT_ATTRIBUTE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CRYPT_ATTRIBUTES {
    pub cAttr: DWORD,
    pub rgAttr: PCRYPT_ATTRIBUTE,
}
impl Default for CRYPT_ATTRIBUTES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CRYPT_ATTRIBUTE_TYPE_VALUE {
    pub pszObjId: windows_core::PSTR,
    pub Value: CRYPT_OBJID_BLOB,
}
pub type CRYPT_ATTR_BLOB = _CRYPTOAPI_BLOB;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CRYPT_BIT_BLOB {
    pub cbData: DWORD,
    pub pbData: *mut BYTE,
    pub cUnusedBits: DWORD,
}
impl Default for CRYPT_BIT_BLOB {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type CRYPT_DATA_BLOB = _CRYPTOAPI_BLOB;
pub type CRYPT_DIGEST_BLOB = _CRYPTOAPI_BLOB;
pub type CRYPT_HASH_BLOB = _CRYPTOAPI_BLOB;
pub type CRYPT_INTEGER_BLOB = _CRYPTOAPI_BLOB;
pub type CRYPT_OBJID_BLOB = _CRYPTOAPI_BLOB;
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct CRYPT_PROVIDER_CERT {
    pub cbStruct: DWORD,
    pub pCert: PCCERT_CONTEXT,
    pub fCommercial: windows_core::BOOL,
    pub fTrustedRoot: windows_core::BOOL,
    pub fSelfSigned: windows_core::BOOL,
    pub fTestCert: windows_core::BOOL,
    pub dwRevokedReason: DWORD,
    pub dwConfidence: DWORD,
    pub dwError: DWORD,
    pub pTrustListContext: *mut CTL_CONTEXT,
    pub fTrustListSignerCert: windows_core::BOOL,
    pub pCtlContext: PCCTL_CONTEXT,
    pub dwCtlError: DWORD,
    pub fIsCyclic: windows_core::BOOL,
    pub pChainElement: PCERT_CHAIN_ELEMENT,
}
impl Default for CRYPT_PROVIDER_CERT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct CRYPT_PROVIDER_DATA {
    pub cbStruct: DWORD,
    pub pWintrustData: *mut WINTRUST_DATA,
    pub fOpenedFile: windows_core::BOOL,
    pub hWndParent: HWND,
    pub pgActionID: *mut windows_core::GUID,
    pub hProv: HCRYPTPROV,
    pub dwError: DWORD,
    pub dwRegSecuritySettings: DWORD,
    pub dwRegPolicySettings: DWORD,
    pub psPfns: *mut CRYPT_PROVIDER_FUNCTIONS,
    pub cdwTrustStepErrors: DWORD,
    pub padwTrustStepErrors: *mut DWORD,
    pub chStores: DWORD,
    pub pahStores: *mut HCERTSTORE,
    pub dwEncoding: DWORD,
    pub hMsg: HCRYPTMSG,
    pub csSigners: DWORD,
    pub pasSigners: *mut CRYPT_PROVIDER_SGNR,
    pub csProvPrivData: DWORD,
    pub pasProvPrivData: *mut CRYPT_PROVIDER_PRIVDATA,
    pub dwSubjectChoice: DWORD,
    pub Anonymous: CRYPT_PROVIDER_DATA_0,
    pub pszUsageOID: *mut i8,
    pub fRecallWithState: windows_core::BOOL,
    pub sftSystemTime: FILETIME,
    pub pszCTLSignerUsageOID: *mut i8,
    pub dwProvFlags: DWORD,
    pub dwFinalError: DWORD,
    pub pRequestUsage: PCERT_USAGE_MATCH,
    pub dwTrustPubSettings: DWORD,
    pub dwUIStateFlags: DWORD,
    pub pSigState: *mut CRYPT_PROVIDER_SIGSTATE,
    pub pSigSettings: *mut WINTRUST_SIGNATURE_SETTINGS,
}
impl Default for CRYPT_PROVIDER_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub union CRYPT_PROVIDER_DATA_0 {
    pub pPDSip: *mut PROVDATA_SIP,
}
impl Default for CRYPT_PROVIDER_DATA_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct CRYPT_PROVIDER_FUNCTIONS {
    pub cbStruct: DWORD,
    pub pfnAlloc: PFN_CPD_MEM_ALLOC,
    pub pfnFree: PFN_CPD_MEM_FREE,
    pub pfnAddStore2Chain: PFN_CPD_ADD_STORE,
    pub pfnAddSgnr2Chain: PFN_CPD_ADD_SGNR,
    pub pfnAddCert2Chain: PFN_CPD_ADD_CERT,
    pub pfnAddPrivData2Chain: PFN_CPD_ADD_PRIVDATA,
    pub pfnInitialize: PFN_PROVIDER_INIT_CALL,
    pub pfnObjectTrust: PFN_PROVIDER_OBJTRUST_CALL,
    pub pfnSignatureTrust: PFN_PROVIDER_SIGTRUST_CALL,
    pub pfnCertificateTrust: PFN_PROVIDER_CERTTRUST_CALL,
    pub pfnFinalPolicy: PFN_PROVIDER_FINALPOLICY_CALL,
    pub pfnCertCheckPolicy: PFN_PROVIDER_CERTCHKPOLICY_CALL,
    pub pfnTestFinalPolicy: PFN_PROVIDER_TESTFINALPOLICY_CALL,
    pub psUIpfns: *mut CRYPT_PROVUI_FUNCS,
    pub pfnCleanupPolicy: PFN_PROVIDER_CLEANUP_CALL,
}
impl Default for CRYPT_PROVIDER_FUNCTIONS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct CRYPT_PROVIDER_PRIVDATA {
    pub cbStruct: DWORD,
    pub gProviderID: windows_core::GUID,
    pub cbProvData: DWORD,
    pub pvProvData: *mut core::ffi::c_void,
}
impl Default for CRYPT_PROVIDER_PRIVDATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct CRYPT_PROVIDER_SGNR {
    pub cbStruct: DWORD,
    pub sftVerifyAsOf: FILETIME,
    pub csCertChain: DWORD,
    pub pasCertChain: *mut CRYPT_PROVIDER_CERT,
    pub dwSignerType: DWORD,
    pub psSigner: *mut CMSG_SIGNER_INFO,
    pub dwError: DWORD,
    pub csCounterSigners: DWORD,
    pub pasCounterSigners: *mut Self,
    pub pChainContext: PCCERT_CHAIN_CONTEXT,
}
impl Default for CRYPT_PROVIDER_SGNR {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct CRYPT_PROVIDER_SIGSTATE {
    pub cbStruct: DWORD,
    pub rhSecondarySigs: *mut HCRYPTMSG,
    pub hPrimarySig: HCRYPTMSG,
    pub fFirstAttemptMade: windows_core::BOOL,
    pub fNoMoreSigs: windows_core::BOOL,
    pub cSecondarySigs: DWORD,
    pub dwCurrentIndex: DWORD,
    pub fSupportMultiSig: windows_core::BOOL,
    pub dwCryptoPolicySupport: DWORD,
    pub iAttemptCount: DWORD,
    pub fCheckedSealing: windows_core::BOOL,
    pub pSealingSignature: *mut SEALING_SIGNATURE_ATTRIBUTE,
}
impl Default for CRYPT_PROVIDER_SIGSTATE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct CRYPT_PROVUI_DATA {
    pub cbStruct: DWORD,
    pub dwFinalError: DWORD,
    pub pYesButtonText: *mut WCHAR,
    pub pNoButtonText: *mut WCHAR,
    pub pMoreInfoButtonText: *mut WCHAR,
    pub pAdvancedLinkText: *mut WCHAR,
    pub pCopyActionText: *mut WCHAR,
    pub pCopyActionTextNoTS: *mut WCHAR,
    pub pCopyActionTextNotSigned: *mut WCHAR,
}
impl Default for CRYPT_PROVUI_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct CRYPT_PROVUI_FUNCS {
    pub cbStruct: DWORD,
    pub psUIData: *mut CRYPT_PROVUI_DATA,
    pub pfnOnMoreInfoClick: PFN_PROVUI_CALL,
    pub pfnOnMoreInfoClickDefault: PFN_PROVUI_CALL,
    pub pfnOnAdvancedClick: PFN_PROVUI_CALL,
    pub pfnOnAdvancedClickDefault: PFN_PROVUI_CALL,
}
impl Default for CRYPT_PROVUI_FUNCS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CTL_CONTEXT {
    pub dwMsgAndCertEncodingType: DWORD,
    pub pbCtlEncoded: *mut BYTE,
    pub cbCtlEncoded: DWORD,
    pub pCtlInfo: PCTL_INFO,
    pub hCertStore: HCERTSTORE,
    pub hCryptMsg: HCRYPTMSG,
    pub pbCtlContent: *mut BYTE,
    pub cbCtlContent: DWORD,
}
impl Default for CTL_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CTL_ENTRY {
    pub SubjectIdentifier: CRYPT_DATA_BLOB,
    pub cAttribute: DWORD,
    pub rgAttribute: PCRYPT_ATTRIBUTE,
}
impl Default for CTL_ENTRY {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CTL_INFO {
    pub dwVersion: DWORD,
    pub SubjectUsage: CTL_USAGE,
    pub ListIdentifier: CRYPT_DATA_BLOB,
    pub SequenceNumber: CRYPT_INTEGER_BLOB,
    pub ThisUpdate: FILETIME,
    pub NextUpdate: FILETIME,
    pub SubjectAlgorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub cCTLEntry: DWORD,
    pub rgCTLEntry: PCTL_ENTRY,
    pub cExtension: DWORD,
    pub rgExtension: PCERT_EXTENSION,
}
impl Default for CTL_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type CTL_USAGE = _CTL_USAGE;
pub type DWORD = u32;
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
pub type HANDLE = *mut core::ffi::c_void;
pub type HCATADMIN = *mut core::ffi::c_void;
pub type HCERTCHAINENGINE = *mut core::ffi::c_void;
pub type HCERTSTORE = *mut core::ffi::c_void;
pub type HCRYPTMSG = *mut core::ffi::c_void;
pub type HCRYPTPROV = usize;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HINSTANCE__ {
    pub unused: i32,
}
pub type HMODULE = *mut HINSTANCE__;
pub type HWND = *mut HWND__;
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HWND__ {
    pub unused: i32,
}
#[cfg_attr(target_arch = "x86", allow(dead_code))]
pub type INT_PTR = isize;
pub const INVALID_HANDLE_VALUE: HANDLE = -1 as _;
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
pub type LONG = i32;
pub type LONGLONG = i64;
pub type LPFILETIME = *mut FILETIME;
pub type LPVOID = *mut core::ffi::c_void;
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct MS_ADDINFO_BLOB {
    pub cbStruct: DWORD,
    pub cbMemObject: DWORD,
    pub pbMemObject: *mut BYTE,
    pub cbMemSignedMsg: DWORD,
    pub pbMemSignedMsg: *mut BYTE,
}
impl Default for MS_ADDINFO_BLOB {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct MS_ADDINFO_CATALOGMEMBER {
    pub cbStruct: DWORD,
    pub pStore: *mut CRYPTCATSTORE,
    pub pMember: *mut CRYPTCATMEMBER,
}
impl Default for MS_ADDINFO_CATALOGMEMBER {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct MS_ADDINFO_DETACHEDSIG {
    pub cbStruct: DWORD,
    pub hSignatureFile: HANDLE,
    pub cbSignatureObject: DWORD,
    pub pbSignatureObject: *mut BYTE,
}
impl Default for MS_ADDINFO_DETACHEDSIG {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct MS_ADDINFO_FLAT {
    pub cbStruct: DWORD,
    pub pIndirectData: *mut SIP_INDIRECT_DATA,
}
impl Default for MS_ADDINFO_FLAT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type PCCERT_CHAIN_CONTEXT = *const _CERT_CHAIN_CONTEXT;
pub type PCCERT_CONTEXT = *const CERT_CONTEXT;
pub type PCCRL_CONTEXT = *const CRL_CONTEXT;
pub type PCCTL_CONTEXT = *const CTL_CONTEXT;
pub type PCERT_CHAIN_ELEMENT = *mut CERT_CHAIN_ELEMENT;
pub type PCERT_CHAIN_PARA = *mut CERT_CHAIN_PARA;
pub type PCERT_ENHKEY_USAGE = *mut _CTL_USAGE;
pub type PCERT_EXTENSION = *mut CERT_EXTENSION;
pub type PCERT_INFO = *mut CERT_INFO;
pub type PCERT_REVOCATION_CRL_INFO = *mut CERT_REVOCATION_CRL_INFO;
pub type PCERT_REVOCATION_INFO = *mut CERT_REVOCATION_INFO;
pub type PCERT_SIMPLE_CHAIN = *mut CERT_SIMPLE_CHAIN;
pub type PCERT_STRONG_SIGN_PARA = *mut CERT_STRONG_SIGN_PARA;
pub type PCERT_STRONG_SIGN_SERIALIZED_INFO = *mut CERT_STRONG_SIGN_SERIALIZED_INFO;
pub type PCERT_TRUST_LIST_INFO = *mut CERT_TRUST_LIST_INFO;
pub type PCERT_USAGE_MATCH = *mut CERT_USAGE_MATCH;
pub type PCRL_ENTRY = *mut CRL_ENTRY;
pub type PCRL_INFO = *mut CRL_INFO;
pub type PCRYPT_ATTRIBUTE = *mut CRYPT_ATTRIBUTE;
pub type PCRYPT_ATTR_BLOB = *mut _CRYPTOAPI_BLOB;
pub type PCTL_ENTRY = *mut CTL_ENTRY;
pub type PCTL_INFO = *mut CTL_INFO;
pub type PFN_CPD_ADD_CERT = Option<
    unsafe extern "C" fn(
        pprovdata: *const CRYPT_PROVIDER_DATA,
        idxsigner: DWORD,
        fcountersigner: windows_core::BOOL,
        idxcountersigner: DWORD,
        pcert2add: PCCERT_CONTEXT,
    ) -> windows_core::BOOL,
>;
pub type PFN_CPD_ADD_PRIVDATA = Option<
    unsafe extern "C" fn(
        pprovdata: *const CRYPT_PROVIDER_DATA,
        pprivdata2add: *const CRYPT_PROVIDER_PRIVDATA,
    ) -> windows_core::BOOL,
>;
pub type PFN_CPD_ADD_SGNR = Option<
    unsafe extern "C" fn(
        pprovdata: *const CRYPT_PROVIDER_DATA,
        fcountersigner: windows_core::BOOL,
        idxsigner: DWORD,
        psgnr2add: *const CRYPT_PROVIDER_SGNR,
    ) -> windows_core::BOOL,
>;
pub type PFN_CPD_ADD_STORE = Option<
    unsafe extern "C" fn(
        pprovdata: *const CRYPT_PROVIDER_DATA,
        hstore2add: HCERTSTORE,
    ) -> windows_core::BOOL,
>;
pub type PFN_CPD_MEM_ALLOC = Option<unsafe extern "C" fn(cbsize: DWORD) -> *mut core::ffi::c_void>;
pub type PFN_CPD_MEM_FREE = Option<unsafe extern "C" fn(pvmem2free: *const core::ffi::c_void)>;
pub type PFN_PROVIDER_CERTCHKPOLICY_CALL = Option<
    unsafe extern "C" fn(
        pprovdata: *const CRYPT_PROVIDER_DATA,
        idxsigner: DWORD,
        fcountersignerchain: windows_core::BOOL,
        idxcountersigner: DWORD,
    ) -> windows_core::BOOL,
>;
pub type PFN_PROVIDER_CERTTRUST_CALL =
    Option<unsafe extern "C" fn(pprovdata: *mut CRYPT_PROVIDER_DATA) -> windows_core::HRESULT>;
pub type PFN_PROVIDER_CLEANUP_CALL =
    Option<unsafe extern "C" fn(pprovdata: *mut CRYPT_PROVIDER_DATA) -> windows_core::HRESULT>;
pub type PFN_PROVIDER_FINALPOLICY_CALL =
    Option<unsafe extern "C" fn(pprovdata: *mut CRYPT_PROVIDER_DATA) -> windows_core::HRESULT>;
pub type PFN_PROVIDER_INIT_CALL =
    Option<unsafe extern "C" fn(pprovdata: *mut CRYPT_PROVIDER_DATA) -> windows_core::HRESULT>;
pub type PFN_PROVIDER_OBJTRUST_CALL =
    Option<unsafe extern "C" fn(pprovdata: *mut CRYPT_PROVIDER_DATA) -> windows_core::HRESULT>;
pub type PFN_PROVIDER_SIGTRUST_CALL =
    Option<unsafe extern "C" fn(pprovdata: *mut CRYPT_PROVIDER_DATA) -> windows_core::HRESULT>;
pub type PFN_PROVIDER_TESTFINALPOLICY_CALL =
    Option<unsafe extern "C" fn(pprovdata: *mut CRYPT_PROVIDER_DATA) -> windows_core::HRESULT>;
pub type PFN_PROVUI_CALL = Option<
    unsafe extern "C" fn(
        hwndsecuritydialog: HWND,
        pprovdata: *const CRYPT_PROVIDER_DATA,
    ) -> windows_core::BOOL,
>;
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct PROVDATA_SIP {
    pub cbStruct: DWORD,
    pub gSubject: windows_core::GUID,
    pub pSip: *mut SIP_DISPATCH_INFO,
    pub pCATSip: *mut SIP_DISPATCH_INFO,
    pub psSipSubjectInfo: *mut SIP_SUBJECTINFO,
    pub psSipCATSubjectInfo: *mut SIP_SUBJECTINFO,
    pub psIndirectData: *mut SIP_INDIRECT_DATA,
}
impl Default for PROVDATA_SIP {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy, Default)]
pub struct SEALING_SIGNATURE_ATTRIBUTE {
    pub version: ULONG,
    pub signerIndex: ULONG,
    pub signatureAlgorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub encryptedDigest: CRYPT_DIGEST_BLOB,
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct SIP_DISPATCH_INFO {
    pub cbSize: DWORD,
    pub hSIP: HANDLE,
    pub pfGet: pCryptSIPGetSignedDataMsg,
    pub pfPut: pCryptSIPPutSignedDataMsg,
    pub pfCreate: pCryptSIPCreateIndirectData,
    pub pfVerify: pCryptSIPVerifyIndirectData,
    pub pfRemove: pCryptSIPRemoveSignedDataMsg,
}
impl Default for SIP_DISPATCH_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy, Default)]
pub struct SIP_INDIRECT_DATA {
    pub Data: CRYPT_ATTRIBUTE_TYPE_VALUE,
    pub DigestAlgorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub Digest: CRYPT_HASH_BLOB,
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct SIP_SUBJECTINFO {
    pub cbSize: DWORD,
    pub pgSubjectType: *mut windows_core::GUID,
    pub hFile: HANDLE,
    pub pwsFileName: windows_core::PCWSTR,
    pub pwsDisplayName: windows_core::PCWSTR,
    pub dwReserved1: DWORD,
    pub dwIntVersion: DWORD,
    pub hProv: HCRYPTPROV,
    pub DigestAlgorithm: CRYPT_ALGORITHM_IDENTIFIER,
    pub dwFlags: DWORD,
    pub dwEncodingType: DWORD,
    pub dwReserved2: DWORD,
    pub fdwCAPISettings: DWORD,
    pub fdwSecuritySettings: DWORD,
    pub dwIndex: DWORD,
    pub dwUnionChoice: DWORD,
    pub Anonymous: SIP_SUBJECTINFO_0,
    pub pClientData: LPVOID,
}
impl Default for SIP_SUBJECTINFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub union SIP_SUBJECTINFO_0 {
    pub psFlat: *mut MS_ADDINFO_FLAT,
    pub psCatMember: *mut MS_ADDINFO_CATALOGMEMBER,
    pub psBlob: *mut MS_ADDINFO_BLOB,
    pub psDetachedSig: *mut MS_ADDINFO_DETACHEDSIG,
}
impl Default for SIP_SUBJECTINFO_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type ULONG = u32;
pub type WCHAR = u16;
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct WINTRUST_BLOB_INFO {
    pub cbStruct: DWORD,
    pub gSubject: windows_core::GUID,
    pub pcwszDisplayName: windows_core::PCWSTR,
    pub cbMemObject: DWORD,
    pub pbMemObject: *mut BYTE,
    pub cbMemSignedMsg: DWORD,
    pub pbMemSignedMsg: *mut BYTE,
}
impl Default for WINTRUST_BLOB_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct WINTRUST_CATALOG_INFO {
    pub cbStruct: DWORD,
    pub dwCatalogVersion: DWORD,
    pub pcwszCatalogFilePath: windows_core::PCWSTR,
    pub pcwszMemberTag: windows_core::PCWSTR,
    pub pcwszMemberFilePath: windows_core::PCWSTR,
    pub hMemberFile: HANDLE,
    pub pbCalculatedFileHash: *mut BYTE,
    pub cbCalculatedFileHash: DWORD,
    pub pcCatalogContext: PCCTL_CONTEXT,
    pub hCatAdmin: HCATADMIN,
}
impl Default for WINTRUST_CATALOG_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct WINTRUST_CERT_INFO {
    pub cbStruct: DWORD,
    pub pcwszDisplayName: windows_core::PCWSTR,
    pub psCertContext: *mut CERT_CONTEXT,
    pub chStores: DWORD,
    pub pahStores: *mut HCERTSTORE,
    pub dwFlags: DWORD,
    pub psftVerifyAsOf: *mut FILETIME,
}
impl Default for WINTRUST_CERT_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct WINTRUST_DATA {
    pub cbStruct: DWORD,
    pub pPolicyCallbackData: LPVOID,
    pub pSIPClientData: LPVOID,
    pub dwUIChoice: DWORD,
    pub fdwRevocationChecks: DWORD,
    pub dwUnionChoice: DWORD,
    pub Anonymous: WINTRUST_DATA_0,
    pub dwStateAction: DWORD,
    pub hWVTStateData: HANDLE,
    pub pwszURLReference: *mut WCHAR,
    pub dwProvFlags: DWORD,
    pub dwUIContext: DWORD,
    pub pSignatureSettings: *mut WINTRUST_SIGNATURE_SETTINGS,
}
impl Default for WINTRUST_DATA {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub union WINTRUST_DATA_0 {
    pub pFile: *mut WINTRUST_FILE_INFO,
    pub pCatalog: *mut WINTRUST_CATALOG_INFO,
    pub pBlob: *mut WINTRUST_BLOB_INFO,
    pub pSgnr: *mut WINTRUST_SGNR_INFO,
    pub pCert: *mut WINTRUST_CERT_INFO,
    pub pDetachedSig: *mut WINTRUST_DETACHED_SIG_INFO,
}
impl Default for WINTRUST_DATA_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct WINTRUST_DETACHED_SIG_BLOBS {
    pub cbContentObject: LARGE_INTEGER,
    pub pbContentObject: *mut BYTE,
    pub cbSignatureObject: DWORD,
    pub pbSignatureObject: *mut BYTE,
}
impl Default for WINTRUST_DETACHED_SIG_BLOBS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct WINTRUST_DETACHED_SIG_FILE_HANDLES {
    pub hContentFile: HANDLE,
    pub hSignatureFile: HANDLE,
}
impl Default for WINTRUST_DETACHED_SIG_FILE_HANDLES {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct WINTRUST_DETACHED_SIG_INFO {
    pub cbStruct: DWORD,
    pub dwUnionChoice: DWORD,
    pub Anonymous: WINTRUST_DETACHED_SIG_INFO_0,
}
impl Default for WINTRUST_DETACHED_SIG_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub union WINTRUST_DETACHED_SIG_INFO_0 {
    pub pDetachedSigHandles: *mut WINTRUST_DETACHED_SIG_FILE_HANDLES,
    pub pDetachedSigBlobs: *mut WINTRUST_DETACHED_SIG_BLOBS,
}
impl Default for WINTRUST_DETACHED_SIG_INFO_0 {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct WINTRUST_FILE_INFO {
    pub cbStruct: DWORD,
    pub pcwszFilePath: windows_core::PCWSTR,
    pub hFile: HANDLE,
    pub pgKnownSubject: *mut windows_core::GUID,
}
impl Default for WINTRUST_FILE_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct WINTRUST_SGNR_INFO {
    pub cbStruct: DWORD,
    pub pcwszDisplayName: windows_core::PCWSTR,
    pub psSignerInfo: *mut CMSG_SIGNER_INFO,
    pub chStores: DWORD,
    pub pahStores: *mut HCERTSTORE,
}
impl Default for WINTRUST_SGNR_INFO {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C, packed(8))]
#[derive(Clone, Copy)]
pub struct WINTRUST_SIGNATURE_SETTINGS {
    pub cbStruct: DWORD,
    pub dwIndex: DWORD,
    pub dwFlags: DWORD,
    pub cSecondarySigs: DWORD,
    pub dwVerifiedSigIndex: DWORD,
    pub pCryptoPolicy: PCERT_STRONG_SIGN_PARA,
}
impl Default for WINTRUST_SIGNATURE_SETTINGS {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub const WTD_CHOICE_FILE: i32 = 1;
pub const WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT: i32 = 128;
pub const WTD_REVOKE_NONE: i32 = 0;
pub const WTD_REVOKE_WHOLECHAIN: i32 = 1;
pub const WTD_STATEACTION_CLOSE: i32 = 2;
pub const WTD_STATEACTION_VERIFY: i32 = 1;
pub const WTD_UI_NONE: i32 = 2;
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct _CERT_CHAIN_CONTEXT {
    pub cbSize: DWORD,
    pub TrustStatus: CERT_TRUST_STATUS,
    pub cChain: DWORD,
    pub rgpChain: *mut PCERT_SIMPLE_CHAIN,
    pub cLowerQualityChainContext: DWORD,
    pub rgpLowerQualityChainContext: *mut PCCERT_CHAIN_CONTEXT,
    pub fHasRevocationFreshnessTime: windows_core::BOOL,
    pub dwRevocationFreshnessTime: DWORD,
    pub dwCreateFlags: DWORD,
    pub ChainId: windows_core::GUID,
}
impl Default for _CERT_CHAIN_CONTEXT {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct _CRYPTOAPI_BLOB {
    pub cbData: DWORD,
    pub pbData: *mut BYTE,
}
impl Default for _CRYPTOAPI_BLOB {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct _CTL_USAGE {
    pub cUsageIdentifier: DWORD,
    pub rgpszUsageIdentifier: *mut windows_core::PSTR,
}
impl Default for _CTL_USAGE {
    fn default() -> Self {
        unsafe { core::mem::zeroed() }
    }
}
pub type pCryptSIPCreateIndirectData = Option<
    unsafe extern "system" fn(
        psubjectinfo: *mut SIP_SUBJECTINFO,
        pcbindirectdata: *mut DWORD,
        pindirectdata: *mut SIP_INDIRECT_DATA,
    ) -> windows_core::BOOL,
>;
pub type pCryptSIPGetSignedDataMsg = Option<
    unsafe extern "system" fn(
        psubjectinfo: *mut SIP_SUBJECTINFO,
        pdwencodingtype: *mut DWORD,
        dwindex: DWORD,
        pcbsigneddatamsg: *mut DWORD,
        pbsigneddatamsg: *mut BYTE,
    ) -> windows_core::BOOL,
>;
pub type pCryptSIPPutSignedDataMsg = Option<
    unsafe extern "system" fn(
        psubjectinfo: *mut SIP_SUBJECTINFO,
        dwencodingtype: DWORD,
        pdwindex: *mut DWORD,
        cbsigneddatamsg: DWORD,
        pbsigneddatamsg: *mut BYTE,
    ) -> windows_core::BOOL,
>;
pub type pCryptSIPRemoveSignedDataMsg = Option<
    unsafe extern "system" fn(
        psubjectinfo: *mut SIP_SUBJECTINFO,
        dwindex: DWORD,
    ) -> windows_core::BOOL,
>;
pub type pCryptSIPVerifyIndirectData = Option<
    unsafe extern "system" fn(
        psubjectinfo: *mut SIP_SUBJECTINFO,
        pindirectdata: *mut SIP_INDIRECT_DATA,
    ) -> windows_core::BOOL,
>;
pub const szOID_COMMON_NAME: windows_core::PCSTR = windows_core::s!("2.5.4.3");
pub const szOID_ORGANIZATION_NAME: windows_core::PCSTR = windows_core::s!("2.5.4.10");
