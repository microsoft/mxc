windows_core::imp::define_winrt_interface!(
    IClosable,
    IClosable_Vtbl,
    0x30d5a829_7fa4_4026_83bb_d75bae4ea99e
);
windows_core::imp::interface_hierarchy!(
    IClosable,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl IClosable {
    pub fn Close(&self) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).Close)(windows_core::Interface::as_raw(self))
                .ok()
        }
    }
}
#[repr(C)]
pub struct IClosable_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub Close: unsafe extern "system" fn(*mut core::ffi::c_void) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IIsoSessionError,
    IIsoSessionError_Vtbl,
    0x39e104da_6f4b_5fe8_a63f_f28fd8c3d606
);
impl IIsoSessionError {
    pub fn Code(&self) -> windows_core::Result<windows_core::HRESULT> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Code)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn IsError(&self) -> windows_core::Result<bool> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).IsError)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn Message(&self) -> windows_core::Result<String> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Message)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| {
                let hstring: windows_core::HSTRING = core::mem::transmute(result__);
                hstring.to_string_lossy()
            })
        }
    }
    pub fn Remediation(&self) -> windows_core::Result<String> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Remediation)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| {
                let hstring: windows_core::HSTRING = core::mem::transmute(result__);
                hstring.to_string_lossy()
            })
        }
    }
}
#[repr(C)]
pub struct IIsoSessionError_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub Code: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut windows_core::HRESULT,
    ) -> windows_core::HRESULT,
    pub IsError:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut bool) -> windows_core::HRESULT,
    pub Message: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub Remediation: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IIsoSessionOps,
    IIsoSessionOps_Vtbl,
    0xabe3e450_1dd6_5c8f_88d1_f5522b785b96
);
impl IIsoSessionOps {
    pub fn BehaviorVersion(&self) -> windows_core::Result<i32> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).BehaviorVersion)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn AddUserAsync(
        &self,
        optenterpriseaccountname: &str,
        optwamtoken: &str,
    ) -> windows_core::Result<windows_future::IAsyncOperation<IsoSessionUserResult>> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).AddUserAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(&windows_core::HSTRING::from(optenterpriseaccountname)),
                core::mem::transmute_copy(&windows_core::HSTRING::from(optwamtoken)),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub fn GetFeatureLevel(&self, feature: IsoSessionFeature) -> windows_core::Result<i32> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).GetFeatureLevel)(
                windows_core::Interface::as_raw(self),
                feature,
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn RemoveUserAsync(
        &self,
        agentusername: &str,
    ) -> windows_core::Result<windows_future::IAsyncOperation<IsoSessionResult>> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).RemoveUserAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(&windows_core::HSTRING::from(agentusername)),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub fn RunProcessWithOptionsAsync<P3>(
        &self,
        agentusername: &str,
        processpath: &str,
        arguments: &str,
        options: P3,
    ) -> windows_core::Result<windows_future::IAsyncOperation<IsoSessionProcessResult>>
    where
        P3: windows_core::Param<IsoSessionProcessOptions>,
    {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).RunProcessWithOptionsAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(&windows_core::HSTRING::from(agentusername)),
                core::mem::transmute_copy(&windows_core::HSTRING::from(processpath)),
                core::mem::transmute_copy(&windows_core::HSTRING::from(arguments)),
                options.param().abi(),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub fn StartSessionAsync(
        &self,
        agentusername: &str,
        optwamtoken: &str,
    ) -> windows_core::Result<windows_future::IAsyncOperation<IsoSessionResult>> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).StartSessionAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(&windows_core::HSTRING::from(agentusername)),
                core::mem::transmute_copy(&windows_core::HSTRING::from(optwamtoken)),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub fn StopSessionAsync(
        &self,
        agentusername: &str,
    ) -> windows_core::Result<windows_future::IAsyncOperation<IsoSessionResult>> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).StopSessionAsync)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(&windows_core::HSTRING::from(agentusername)),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
}
#[repr(C)]
pub struct IIsoSessionOps_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub BehaviorVersion:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut i32) -> windows_core::HRESULT,
    pub AddUserAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub GetFeatureLevel: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        IsoSessionFeature,
        *mut i32,
    ) -> windows_core::HRESULT,
    pub RemoveUserAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub RunProcessWithOptionsAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub StartSessionAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub StopSessionAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IIsoSessionOpsPreview2,
    IIsoSessionOpsPreview2_Vtbl,
    0x2e26214d_02c1_5dc5_9ce7_f9a41cddd5b1
);
impl IIsoSessionOpsPreview2 {
    pub fn AddUserAsync2(
        &self,
        optappid: &str,
        optenterpriseaccountname: &str,
        optwamtoken: &str,
    ) -> windows_core::Result<windows_future::IAsyncOperation<IsoSessionUserResult>> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).AddUserAsync2)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(&windows_core::HSTRING::from(optappid)),
                core::mem::transmute_copy(&windows_core::HSTRING::from(optenterpriseaccountname)),
                core::mem::transmute_copy(&windows_core::HSTRING::from(optwamtoken)),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
}
#[repr(C)]
pub struct IIsoSessionOpsPreview2_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub AddUserAsync2: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IIsoSessionOpsPreview4,
    IIsoSessionOpsPreview4_Vtbl,
    0x4d27018c_d1b8_5cdb_9e41_97635fbb59fd
);
impl IIsoSessionOpsPreview4 {
    pub fn AddUserAsync3(
        &self,
        optappid: &str,
        parentwindowid: WindowId,
    ) -> windows_core::Result<windows_future::IAsyncOperation<IsoSessionUserResult>> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).AddUserAsync3)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(&windows_core::HSTRING::from(optappid)),
                parentwindowid,
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub fn StartSessionAsync2(
        &self,
        agentusername: &str,
        parentwindowid: WindowId,
    ) -> windows_core::Result<windows_future::IAsyncOperation<IsoSessionResult>> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).StartSessionAsync2)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(&windows_core::HSTRING::from(agentusername)),
                parentwindowid,
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
}
#[repr(C)]
pub struct IIsoSessionOpsPreview4_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    IsDeducedEnterpriseAgentUserSupported: usize,
    pub AddUserAsync3: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        WindowId,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub StartSessionAsync2: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
        WindowId,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IIsoSessionProcess,
    IIsoSessionProcess_Vtbl,
    0x1cccc074_ce04_527c_8b2f_d367930af570
);
impl IIsoSessionProcess {
    pub fn ErrorHandle(&self) -> windows_core::Result<u64> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).ErrorHandle)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn ExitCode(&self) -> windows_core::Result<i32> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).ExitCode)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn InputHandle(&self) -> windows_core::Result<u64> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).InputHandle)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn OutputHandle(&self) -> windows_core::Result<u64> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).OutputHandle)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| result__)
        }
    }
    pub fn CloseStandardInput(&self) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).CloseStandardInput)(
                windows_core::Interface::as_raw(self),
            )
            .ok()
        }
    }
    pub fn ResizeConsole(&self, columns: u16, rows: u16) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).ResizeConsole)(
                windows_core::Interface::as_raw(self),
                columns,
                rows,
            )
            .ok()
        }
    }
    pub fn SendCtrlClose(&self) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).SendCtrlClose)(windows_core::Interface::as_raw(
                self,
            ))
            .ok()
        }
    }
    pub fn Terminate(&self) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).Terminate)(windows_core::Interface::as_raw(self))
                .ok()
        }
    }
    pub fn WaitForExit(&self, timeoutms: u32) -> windows_core::Result<i32> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).WaitForExit)(
                windows_core::Interface::as_raw(self),
                timeoutms,
                &mut result__,
            )
            .map(|| result__)
        }
    }
}
#[repr(C)]
pub struct IIsoSessionProcess_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub ErrorHandle:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut u64) -> windows_core::HRESULT,
    pub ExitCode:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut i32) -> windows_core::HRESULT,
    pub InputHandle:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut u64) -> windows_core::HRESULT,
    pub OutputHandle:
        unsafe extern "system" fn(*mut core::ffi::c_void, *mut u64) -> windows_core::HRESULT,
    pub CloseStandardInput:
        unsafe extern "system" fn(*mut core::ffi::c_void) -> windows_core::HRESULT,
    pub ResizeConsole:
        unsafe extern "system" fn(*mut core::ffi::c_void, u16, u16) -> windows_core::HRESULT,
    pub SendCtrlClose: unsafe extern "system" fn(*mut core::ffi::c_void) -> windows_core::HRESULT,
    pub Terminate: unsafe extern "system" fn(*mut core::ffi::c_void) -> windows_core::HRESULT,
    pub WaitForExit:
        unsafe extern "system" fn(*mut core::ffi::c_void, u32, *mut i32) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IIsoSessionProcessOptions,
    IIsoSessionProcessOptions_Vtbl,
    0x20e0f2f6_3b48_5f60_b97c_e856754ded74
);
impl IIsoSessionProcessOptions {
    pub fn Environment(
        &self,
    ) -> windows_core::Result<windows_collections::IMap<windows_core::HSTRING, windows_core::HSTRING>>
    {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Environment)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub fn SetInteractiveConsole(&self, value: bool) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).SetInteractiveConsole)(
                windows_core::Interface::as_raw(self),
                value,
            )
            .ok()
        }
    }
    pub fn SetRedirectStandardError(&self, value: bool) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).SetRedirectStandardError)(
                windows_core::Interface::as_raw(self),
                value,
            )
            .ok()
        }
    }
    pub fn SetRedirectStandardInput(&self, value: bool) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).SetRedirectStandardInput)(
                windows_core::Interface::as_raw(self),
                value,
            )
            .ok()
        }
    }
    pub fn SetRedirectStandardOutput(&self, value: bool) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).SetRedirectStandardOutput)(
                windows_core::Interface::as_raw(self),
                value,
            )
            .ok()
        }
    }
    pub fn SetTimeoutMilliseconds(&self, value: u32) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).SetTimeoutMilliseconds)(
                windows_core::Interface::as_raw(self),
                value,
            )
            .ok()
        }
    }
    pub fn SetWorkingDirectory(&self, value: &str) -> windows_core::Result<()> {
        unsafe {
            (windows_core::Interface::vtable(self).SetWorkingDirectory)(
                windows_core::Interface::as_raw(self),
                core::mem::transmute_copy(&windows_core::HSTRING::from(value)),
            )
            .ok()
        }
    }
}
#[repr(C)]
pub struct IIsoSessionProcessOptions_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub Environment: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    InteractiveConsole: usize,
    pub SetInteractiveConsole:
        unsafe extern "system" fn(*mut core::ffi::c_void, bool) -> windows_core::HRESULT,
    RedirectStandardError: usize,
    pub SetRedirectStandardError:
        unsafe extern "system" fn(*mut core::ffi::c_void, bool) -> windows_core::HRESULT,
    RedirectStandardInput: usize,
    pub SetRedirectStandardInput:
        unsafe extern "system" fn(*mut core::ffi::c_void, bool) -> windows_core::HRESULT,
    RedirectStandardOutput: usize,
    pub SetRedirectStandardOutput:
        unsafe extern "system" fn(*mut core::ffi::c_void, bool) -> windows_core::HRESULT,
    TimeoutMilliseconds: usize,
    pub SetTimeoutMilliseconds:
        unsafe extern "system" fn(*mut core::ffi::c_void, u32) -> windows_core::HRESULT,
    WorkingDirectory: usize,
    pub SetWorkingDirectory: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IIsoSessionProcessResult,
    IIsoSessionProcessResult_Vtbl,
    0x30c5f8a5_efb8_5872_b8f9_be625090b9ba
);
impl IIsoSessionProcessResult {
    pub fn Error(&self) -> windows_core::Result<IsoSessionError> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Error)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
    pub fn Process(&self) -> windows_core::Result<IsoSessionProcess> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Process)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
}
#[repr(C)]
pub struct IIsoSessionProcessResult_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub Error: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub Process: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IIsoSessionResult,
    IIsoSessionResult_Vtbl,
    0xc0f5de66_c487_571c_87a0_13a0854a7db0
);
impl IIsoSessionResult {
    pub fn Error(&self) -> windows_core::Result<IsoSessionError> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Error)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
}
#[repr(C)]
pub struct IIsoSessionResult_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub Error: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
windows_core::imp::define_winrt_interface!(
    IIsoSessionUserResult,
    IIsoSessionUserResult_Vtbl,
    0x8733fb07_cce2_5483_95a7_0a68cbd7641a
);
impl IIsoSessionUserResult {
    pub fn AgentUserName(&self) -> windows_core::Result<String> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).AgentUserName)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| {
                let hstring: windows_core::HSTRING = core::mem::transmute(result__);
                hstring.to_string_lossy()
            })
        }
    }
    pub fn AgentUserSid(&self) -> windows_core::Result<String> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).AgentUserSid)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| {
                let hstring: windows_core::HSTRING = core::mem::transmute(result__);
                hstring.to_string_lossy()
            })
        }
    }
    pub fn EphemeralWorkspacePath(&self) -> windows_core::Result<String> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).EphemeralWorkspacePath)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .map(|| {
                let hstring: windows_core::HSTRING = core::mem::transmute(result__);
                hstring.to_string_lossy()
            })
        }
    }
    pub fn Error(&self) -> windows_core::Result<IsoSessionError> {
        unsafe {
            let mut result__ = core::mem::zeroed();
            (windows_core::Interface::vtable(self).Error)(
                windows_core::Interface::as_raw(self),
                &mut result__,
            )
            .and_then(|| windows_core::imp::from_abi(result__))
        }
    }
}
#[repr(C)]
pub struct IIsoSessionUserResult_Vtbl {
    pub base__: windows_core::IInspectable_Vtbl,
    pub AgentUserName: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub AgentUserSid: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub EphemeralWorkspacePath: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
    pub Error: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> windows_core::HRESULT,
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsoSessionError(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    IsoSessionError,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl windows_core::RuntimeType for IsoSessionError {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IIsoSessionError>();
}
unsafe impl windows_core::Interface for IsoSessionError {
    type Vtable = <IIsoSessionError as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IIsoSessionError as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl core::ops::Deref for IsoSessionError {
    type Target = IIsoSessionError;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for IsoSessionError {
    const NAME: &'static str = "Windows.AI.IsolationSession.Preview.IsoSessionError";
}
unsafe impl Send for IsoSessionError {}
unsafe impl Sync for IsoSessionError {}
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IsoSessionFeature(pub i32);
impl IsoSessionFeature {
    pub const LocalAgentUser: Self = Self(1);
    pub const AppScopedRegistration: Self = Self(3);
    pub const DeducedEnterpriseAgentUser: Self = Self(4);
}
impl windows_core::imp::TypeKind for IsoSessionFeature {
    type TypeKind = windows_core::imp::CopyType;
}
impl windows_core::RuntimeType for IsoSessionFeature {
    const SIGNATURE: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"enum(Windows.AI.IsolationSession.Preview.IsoSessionFeature;i4)",
    );
    const NAME: windows_core::imp::ConstBuffer = windows_core::imp::ConstBuffer::from_slice(
        b"Windows.AI.IsolationSession.Preview.IsoSessionFeature",
    );
}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsoSessionOps(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    IsoSessionOps,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl IsoSessionOps {
    pub fn new() -> windows_core::Result<Self> {
        Self::IActivationFactory(|f| f.ActivateInstance::<Self>())
    }
    fn IActivationFactory<
        R,
        F: FnOnce(&windows_core::imp::IGenericFactory) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            IsoSessionOps,
            windows_core::imp::IGenericFactory,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
}
impl windows_core::RuntimeType for IsoSessionOps {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IIsoSessionOps>();
}
unsafe impl windows_core::Interface for IsoSessionOps {
    type Vtable = <IIsoSessionOps as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IIsoSessionOps as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl core::ops::Deref for IsoSessionOps {
    type Target = IIsoSessionOps;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for IsoSessionOps {
    const NAME: &'static str = "Windows.AI.IsolationSession.Preview.IsoSessionOps";
}
unsafe impl Send for IsoSessionOps {}
unsafe impl Sync for IsoSessionOps {}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsoSessionProcess(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    IsoSessionProcess,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl windows_core::RuntimeType for IsoSessionProcess {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IIsoSessionProcess>();
}
unsafe impl windows_core::Interface for IsoSessionProcess {
    type Vtable = <IIsoSessionProcess as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IIsoSessionProcess as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl core::ops::Deref for IsoSessionProcess {
    type Target = IIsoSessionProcess;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for IsoSessionProcess {
    const NAME: &'static str = "Windows.AI.IsolationSession.Preview.IsoSessionProcess";
}
unsafe impl Send for IsoSessionProcess {}
unsafe impl Sync for IsoSessionProcess {}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsoSessionProcessOptions(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    IsoSessionProcessOptions,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl IsoSessionProcessOptions {
    pub fn new() -> windows_core::Result<Self> {
        Self::IActivationFactory(|f| f.ActivateInstance::<Self>())
    }
    fn IActivationFactory<
        R,
        F: FnOnce(&windows_core::imp::IGenericFactory) -> windows_core::Result<R>,
    >(
        callback: F,
    ) -> windows_core::Result<R> {
        static SHARED: windows_core::imp::FactoryCache<
            IsoSessionProcessOptions,
            windows_core::imp::IGenericFactory,
        > = windows_core::imp::FactoryCache::new();
        SHARED.call(callback)
    }
}
impl windows_core::RuntimeType for IsoSessionProcessOptions {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IIsoSessionProcessOptions>();
}
unsafe impl windows_core::Interface for IsoSessionProcessOptions {
    type Vtable = <IIsoSessionProcessOptions as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IIsoSessionProcessOptions as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl core::ops::Deref for IsoSessionProcessOptions {
    type Target = IIsoSessionProcessOptions;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for IsoSessionProcessOptions {
    const NAME: &'static str = "Windows.AI.IsolationSession.Preview.IsoSessionProcessOptions";
}
unsafe impl Send for IsoSessionProcessOptions {}
unsafe impl Sync for IsoSessionProcessOptions {}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsoSessionProcessResult(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    IsoSessionProcessResult,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl windows_core::RuntimeType for IsoSessionProcessResult {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IIsoSessionProcessResult>();
}
unsafe impl windows_core::Interface for IsoSessionProcessResult {
    type Vtable = <IIsoSessionProcessResult as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IIsoSessionProcessResult as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl core::ops::Deref for IsoSessionProcessResult {
    type Target = IIsoSessionProcessResult;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for IsoSessionProcessResult {
    const NAME: &'static str = "Windows.AI.IsolationSession.Preview.IsoSessionProcessResult";
}
unsafe impl Send for IsoSessionProcessResult {}
unsafe impl Sync for IsoSessionProcessResult {}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsoSessionResult(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    IsoSessionResult,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl windows_core::RuntimeType for IsoSessionResult {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IIsoSessionResult>();
}
unsafe impl windows_core::Interface for IsoSessionResult {
    type Vtable = <IIsoSessionResult as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IIsoSessionResult as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl core::ops::Deref for IsoSessionResult {
    type Target = IIsoSessionResult;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for IsoSessionResult {
    const NAME: &'static str = "Windows.AI.IsolationSession.Preview.IsoSessionResult";
}
unsafe impl Send for IsoSessionResult {}
unsafe impl Sync for IsoSessionResult {}
#[repr(transparent)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IsoSessionUserResult(windows_core::IUnknown);
windows_core::imp::interface_hierarchy!(
    IsoSessionUserResult,
    windows_core::IUnknown,
    windows_core::IInspectable
);
impl windows_core::RuntimeType for IsoSessionUserResult {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::for_class::<Self, IIsoSessionUserResult>();
}
unsafe impl windows_core::Interface for IsoSessionUserResult {
    type Vtable = <IIsoSessionUserResult as windows_core::Interface>::Vtable;
    const IID: windows_core::GUID = <IIsoSessionUserResult as windows_core::Interface>::IID;
    const INSPECTABLE: bool = true;
}
impl core::ops::Deref for IsoSessionUserResult {
    type Target = IIsoSessionUserResult;
    fn deref(&self) -> &Self::Target {
        unsafe { core::mem::transmute(self) }
    }
}
impl windows_core::RuntimeName for IsoSessionUserResult {
    const NAME: &'static str = "Windows.AI.IsolationSession.Preview.IsoSessionUserResult";
}
unsafe impl Send for IsoSessionUserResult {}
unsafe impl Sync for IsoSessionUserResult {}
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct WindowId {
    pub value: u64,
}
impl windows_core::imp::TypeKind for WindowId {
    type TypeKind = windows_core::imp::CopyType;
}
impl windows_core::RuntimeType for WindowId {
    const SIGNATURE: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::from_slice(b"struct(Windows.UI.WindowId;u8)");
    const NAME: windows_core::imp::ConstBuffer =
        windows_core::imp::ConstBuffer::from_slice(b"Windows.UI.WindowId");
}
