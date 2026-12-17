pub trait BackendContainer {
    fn can_be_used_on_host(&self) -> Result<(), String>;
}
