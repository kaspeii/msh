pub fn profile() -> tempfile::TempDir {
    #[cfg(windows)]
    {
        let local = directories::BaseDirs::new().unwrap();
        tempfile::tempdir_in(local.data_local_dir()).unwrap()
    }
    #[cfg(unix)]
    tempfile::tempdir().unwrap()
}
