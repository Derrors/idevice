//! iOS Installation Proxy Service Client
//!
//! Provides functionality for interacting with the installation_proxy service on iOS devices,
//! which allows querying and managing installed applications.

use std::collections::HashMap;

use plist::Dictionary;

use crate::{Idevice, IdeviceError, IdeviceService, obf};

/// Errors specific to installation proxy operations
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum InstallationProxyError {
    #[error("installation proxy operation failed: {0}")]
    OperationFailed(String),
    #[error("malformed package archive: {0}")]
    MalformedPackageArchive(#[from] async_zip::error::ZipError),
}

impl InstallationProxyError {
    pub fn sub_code(&self) -> i32 {
        match self {
            Self::OperationFailed(_) => 1,
            Self::MalformedPackageArchive(_) => 2,
        }
    }
}

/// Client for interacting with the iOS installation proxy service
///
/// This service provides access to information about installed applications
/// and can perform application management operations.
#[derive(Debug)]
pub struct InstallationProxyClient {
    /// The underlying device connection with established installation_proxy service
    pub idevice: Idevice,
}

impl IdeviceService for InstallationProxyClient {
    /// Returns the installation proxy service name as registered with lockdownd
    fn service_name() -> std::borrow::Cow<'static, str> {
        obf!("com.apple.mobile.installation_proxy")
    }

    async fn from_stream(idevice: Idevice) -> Result<Self, crate::IdeviceError> {
        Ok(Self::new(idevice))
    }

    fn get_socket(&mut self) -> Option<&mut Box<dyn crate::ReadWrite>> {
        self.idevice.socket_mut()
    }
}

impl InstallationProxyClient {
    /// Creates a new installation proxy client from an existing device connection
    ///
    /// # Arguments
    /// * `idevice` - Pre-established device connection
    pub fn new(idevice: Idevice) -> Self {
        Self { idevice }
    }

    /// Retrieves information about installed applications
    ///
    /// # Arguments
    /// * `application_type` - Optional filter for application type:
    ///   - "System" for system applications
    ///   - "User" for user-installed applications
    ///   - "Any" for all applications (default)
    /// * `bundle_identifiers` - Optional list of specific bundle IDs to query
    ///
    /// # Returns
    /// A HashMap mapping bundle identifiers to application information plist values
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - The response is malformed
    /// - The service returns an error
    ///
    /// # Example
    /// ```rust,no_run
    /// # async fn example(
    /// #     client: &mut idevice::installation_proxy::InstallationProxyClient,
    /// # ) -> Result<(), idevice::IdeviceError> {
    /// let apps = client.get_apps(Some("User"), None).await?;
    /// for (bundle_id, info) in apps {
    ///     println!("{}: {:?}", bundle_id, info);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn get_apps(
        &mut self,
        application_type: Option<&str>,
        bundle_identifiers: Option<Vec<String>>,
    ) -> Result<HashMap<String, plist::Value>, IdeviceError> {
        let application_type = application_type.unwrap_or("Any");

        let req = crate::plist!({
            "Command": "Lookup",
            "ClientOptions": {
                "ApplicationType": application_type,
                "BundleIDs":? bundle_identifiers,
            }
        });
        self.idevice.send_plist(req).await?;

        let mut res = self.idevice.read_plist().await?;
        match res.remove("LookupResult") {
            Some(plist::Value::Dictionary(res)) => {
                Ok(res.into_iter().collect::<HashMap<String, plist::Value>>())
            }
            _ => Err(IdeviceError::UnexpectedResponse(
                "missing LookupResult dictionary in response".into(),
            )),
        }
    }

    /// Installs an application package on the device
    ///
    /// # Arguments
    /// * `package_path` - Path to the .ipa package in the AFC jail (device's installation directory)
    /// * `options` - Optional installation options as a plist dictionary
    ///
    /// # Returns
    /// `Ok(())` on successful installation
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - The installation fails
    /// - The service returns an error
    ///
    /// # Note
    /// The package_path should be relative to the AFC jail root
    pub async fn install(
        &mut self,
        package_path: impl Into<String>,
        options: Option<plist::Value>,
    ) -> Result<(), IdeviceError> {
        self.install_with_callback(package_path, options, |_| async {}, ())
            .await
    }

    /// Installs an application package on the device
    ///
    /// # Arguments
    /// * `package_path` - Path to the .ipa package in the AFC jail (device's installation directory)
    /// * `options` - Optional installation options as a plist dictionary
    /// * `callback` - Progress callback that receives (percent_complete, state)
    /// * `state` - State to pass to the callback
    ///
    /// # Returns
    /// `Ok(())` on successful installation
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - The installation fails
    /// - The service returns an error
    ///
    /// # Note
    /// The package_path should be relative to the AFC jail root
    pub async fn install_with_callback<Fut, S>(
        &mut self,
        package_path: impl Into<String>,
        options: Option<plist::Value>,
        callback: impl Fn((u64, S)) -> Fut,
        state: S,
    ) -> Result<(), IdeviceError>
    where
        Fut: std::future::Future<Output = ()>,
        S: Clone,
    {
        let package_path = package_path.into();
        let options = options.unwrap_or(plist::Value::Dictionary(Dictionary::new()));

        let command = crate::plist!({
            "Command": "Install",
            "ClientOptions": options,
            "PackagePath": package_path,
        });

        self.idevice.send_plist(command).await?;

        self.watch_completion(callback, state).await
    }

    /// Upgrades an existing application on the device
    ///
    /// # Arguments
    /// * `package_path` - Path to the .ipa package in the AFC jail (device's installation directory)
    /// * `options` - Optional upgrade options as a plist dictionary
    ///
    /// # Returns
    /// `Ok(())` on successful upgrade
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - The upgrade fails
    /// - The service returns an error
    pub async fn upgrade(
        &mut self,
        package_path: impl Into<String>,
        options: Option<plist::Value>,
    ) -> Result<(), IdeviceError> {
        self.upgrade_with_callback(package_path, options, |_| async {}, ())
            .await
    }

    /// Upgrades an existing application on the device
    ///
    /// # Arguments
    /// * `package_path` - Path to the .ipa package in the AFC jail (device's installation directory)
    /// * `options` - Optional upgrade options as a plist dictionary
    /// * `callback` - Progress callback that receives (percent_complete, state)
    /// * `state` - State to pass to the callback
    ///
    /// # Returns
    /// `Ok(())` on successful upgrade
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - The upgrade fails
    /// - The service returns an error
    pub async fn upgrade_with_callback<Fut, S>(
        &mut self,
        package_path: impl Into<String>,
        options: Option<plist::Value>,
        callback: impl Fn((u64, S)) -> Fut,
        state: S,
    ) -> Result<(), IdeviceError>
    where
        Fut: std::future::Future<Output = ()>,
        S: Clone,
    {
        let package_path = package_path.into();
        let options = options.unwrap_or(plist::Value::Dictionary(Dictionary::new()));

        let command = crate::plist!({
            "Command": "Upgrade",
            "ClientOptions": options,
            "PackagePath": package_path,
        });

        self.idevice.send_plist(command).await?;

        self.watch_completion(callback, state).await
    }

    /// Uninstalls an application from the device
    ///
    /// # Arguments
    /// * `bundle_id` - Bundle identifier of the application to uninstall
    /// * `options` - Optional uninstall options as a plist dictionary
    ///
    /// # Returns
    /// `Ok(())` on successful uninstallation
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - The uninstallation fails
    /// - The service returns an error
    pub async fn uninstall(
        &mut self,
        bundle_id: impl Into<String>,
        options: Option<plist::Value>,
    ) -> Result<(), IdeviceError> {
        self.uninstall_with_callback(bundle_id, options, |_| async {}, ())
            .await
    }

    /// Uninstalls an application from the device
    ///
    /// # Arguments
    /// * `bundle_id` - Bundle identifier of the application to uninstall
    /// * `options` - Optional uninstall options as a plist dictionary
    /// * `callback` - Progress callback that receives (percent_complete, state)
    /// * `state` - State to pass to the callback
    ///
    /// # Returns
    /// `Ok(())` on successful uninstallation
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - The uninstallation fails
    /// - The service returns an error
    pub async fn uninstall_with_callback<Fut, S>(
        &mut self,
        bundle_id: impl Into<String>,
        options: Option<plist::Value>,
        callback: impl Fn((u64, S)) -> Fut,
        state: S,
    ) -> Result<(), IdeviceError>
    where
        Fut: std::future::Future<Output = ()>,
        S: Clone,
    {
        let bundle_id = bundle_id.into();
        let options = options.unwrap_or(plist::Value::Dictionary(Dictionary::new()));

        let command = crate::plist!({
            "Command": "Uninstall",
            "ApplicationIdentifier": bundle_id,
            "ClientOptions": options,
        });

        self.idevice.send_plist(command).await?;

        self.watch_completion(callback, state).await
    }

    /// Checks if the device capabilities match the required capabilities
    ///
    /// # Arguments
    /// * `capabilities` - List of required capabilities as plist values
    /// * `options` - Optional check options as a plist dictionary
    ///
    /// # Returns
    /// `true` if all capabilities are supported, `false` otherwise
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - The service returns an error
    pub async fn check_capabilities_match(
        &mut self,
        capabilities: Vec<plist::Value>,
        options: Option<plist::Value>,
    ) -> Result<bool, IdeviceError> {
        let options = options.unwrap_or(plist::Value::Dictionary(Dictionary::new()));

        let command = crate::plist!({
            "Command": "CheckCapabilitiesMatch",
            "ClientOptions": options,
            "Capabilities": capabilities
        });

        self.idevice.send_plist(command).await?;
        let mut res = self.idevice.read_plist().await?;

        if let Some(caps) = res.remove("LookupResult").and_then(|x| x.as_boolean()) {
            Ok(caps)
        } else {
            Err(IdeviceError::UnexpectedResponse(
                "missing LookupResult boolean in CheckCapabilitiesMatch response".into(),
            ))
        }
    }

    /// Browses installed applications on the device
    ///
    /// # Arguments
    /// * `options` - Optional browse options as a plist dictionary
    ///
    /// # Returns
    /// A vector of plist values representing application information
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - The service returns an error
    ///
    /// # Note
    /// This method streams application information in chunks and collects them into a single vector
    pub async fn browse(
        &mut self,
        options: Option<plist::Value>,
    ) -> Result<Vec<plist::Value>, IdeviceError> {
        let options = options.unwrap_or(plist::Value::Dictionary(Dictionary::new()));

        let command = crate::plist!({
            "Command": "Browse",
            "ClientOptions": options,
        });

        self.idevice.send_plist(command).await?;

        let mut values = Vec::new();
        loop {
            let mut res = self.idevice.read_plist().await?;

            let has_list =
                if let Some(list) = res.remove("CurrentList").and_then(|x| x.into_array()) {
                    values.extend(list);
                    true
                } else {
                    false
                };

            if res.get("Status").and_then(|x| x.as_string()) == Some("Complete") {
                break;
            }

            if !has_list {
                return Err(IdeviceError::UnexpectedResponse(
                    "browse response missing CurrentList before Complete".into(),
                ));
            }
        }
        Ok(values)
    }

    /// Watches for operation completion and handles progress callbacks
    ///
    /// # Arguments
    /// * `callback` - Optional progress callback that receives (percent_complete, state)
    /// * `state` - Optional state to pass to the callback
    ///
    /// # Returns
    /// `Ok(())` when the operation completes successfully
    ///
    /// # Errors
    /// Returns `IdeviceError` if:
    /// - Communication fails
    /// - The operation fails
    /// - The service returns an error
    async fn watch_completion<Fut, S>(
        &mut self,
        callback: impl Fn((u64, S)) -> Fut,
        state: S,
    ) -> Result<(), IdeviceError>
    where
        Fut: std::future::Future<Output = ()>,
        S: Clone,
    {
        loop {
            let mut res = self.idevice.read_plist().await?;

            if let Some(e) = res.remove("ErrorDescription").and_then(|x| x.into_string()) {
                return Err(InstallationProxyError::OperationFailed(e.to_string()).into());
            }

            if let Some(c) = res
                .remove("PercentComplete")
                .and_then(|x| x.as_unsigned_integer())
            {
                callback((c, state.clone())).await;
            }

            if let Some(c) = res.remove("Status").and_then(|x| x.into_string())
                && c == "Complete"
            {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(feature = "rsd")]
impl crate::RsdService for InstallationProxyClient {
    fn rsd_service_name() -> std::borrow::Cow<'static, str> {
        crate::obf!("com.apple.mobile.installation_proxy.shim.remote")
    }
    async fn from_stream(stream: Box<dyn crate::ReadWrite>) -> Result<Self, crate::IdeviceError> {
        let mut idevice = crate::Idevice::new(stream, "");
        idevice.rsd_checkin().await?;
        Ok(Self::new(idevice))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn read_framed_plist<R: tokio::io::AsyncRead + Unpin>(r: &mut R) -> plist::Value {
        let mut len_buf = [0u8; 4];
        r.read_exact(&mut len_buf).await.unwrap();
        let len = u32::from_be_bytes(len_buf) as usize;
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await.unwrap();
        plist::from_bytes(&body).unwrap()
    }

    async fn write_framed_plist<W: tokio::io::AsyncWrite + Unpin>(w: &mut W, val: &plist::Value) {
        let mut body = Vec::new();
        val.to_writer_xml(&mut body).unwrap();
        w.write_all(&(body.len() as u32).to_be_bytes())
            .await
            .unwrap();
        w.write_all(&body).await.unwrap();
        w.flush().await.unwrap();
    }

    #[tokio::test]
    async fn browse_handles_final_complete_without_current_list_and_rejects_unexpected_frames() {
        // 1) Multi-chunk browse ending with bare {"Status": "Complete"} (no CurrentList).
        {
            let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
            let server = tokio::spawn(async move {
                let req = read_framed_plist(&mut server_io).await;
                assert_eq!(
                    req.as_dictionary()
                        .and_then(|d| d.get("Command"))
                        .and_then(plist::Value::as_string),
                    Some("Browse")
                );
                let chunk1 = crate::plist!({
                    "Status": "Browsing",
                    "CurrentList": [
                        { "CFBundleIdentifier": "com.example.one" },
                        { "CFBundleIdentifier": "com.example.two" },
                    ],
                });
                let chunk2 = crate::plist!({
                    "Status": "Browsing",
                    "CurrentList": [
                        { "CFBundleIdentifier": "com.example.three" },
                    ],
                });
                let done = crate::plist!({ "Status": "Complete" });
                write_framed_plist(&mut server_io, &chunk1).await;
                write_framed_plist(&mut server_io, &chunk2).await;
                write_framed_plist(&mut server_io, &done).await;
            });

            let mut client = InstallationProxyClient::new(Idevice::new(Box::new(client_io), "t"));
            let apps = client.browse(None).await.expect("browse must succeed");
            server.await.unwrap();
            let ids: Vec<&str> = apps
                .iter()
                .filter_map(|v| v.as_dictionary()?.get("CFBundleIdentifier")?.as_string())
                .collect();
            assert_eq!(
                ids,
                vec!["com.example.one", "com.example.two", "com.example.three"]
            );
        }

        // 2) Final frame carrying both CurrentList and Status=Complete includes its entries.
        {
            let (client_io, mut server_io) = tokio::io::duplex(8 * 1024);
            let server = tokio::spawn(async move {
                let _ = read_framed_plist(&mut server_io).await;
                let combined = crate::plist!({
                    "Status": "Complete",
                    "CurrentList": [
                        { "CFBundleIdentifier": "com.example.only" },
                    ],
                });
                write_framed_plist(&mut server_io, &combined).await;
            });

            let mut client = InstallationProxyClient::new(Idevice::new(Box::new(client_io), "t"));
            let apps = client.browse(None).await.expect("combined Complete frame");
            server.await.unwrap();
            assert_eq!(apps.len(), 1);
            assert_eq!(
                apps[0]
                    .as_dictionary()
                    .and_then(|d| d.get("CFBundleIdentifier"))
                    .and_then(plist::Value::as_string),
                Some("com.example.only")
            );
        }

        // 3) Empty bare {"Status": "Complete"} succeeds with empty Vec.
        {
            let (client_io, mut server_io) = tokio::io::duplex(4 * 1024);
            let server = tokio::spawn(async move {
                let _ = read_framed_plist(&mut server_io).await;
                let done = crate::plist!({ "Status": "Complete" });
                write_framed_plist(&mut server_io, &done).await;
            });

            let mut client = InstallationProxyClient::new(Idevice::new(Box::new(client_io), "t"));
            let apps = client.browse(None).await.expect("empty Complete frame");
            server.await.unwrap();
            assert!(apps.is_empty());
        }

        // 4) Non-Complete frame missing CurrentList must fail with UnexpectedResponse (never silently truncate).
        {
            let (client_io, mut server_io) = tokio::io::duplex(8 * 1024);
            let server = tokio::spawn(async move {
                let _ = read_framed_plist(&mut server_io).await;
                let chunk1 = crate::plist!({
                    "Status": "Browsing",
                    "CurrentList": [ { "CFBundleIdentifier": "com.example.partial" } ],
                });
                let malformed = crate::plist!({ "Status": "Browsing" });
                write_framed_plist(&mut server_io, &chunk1).await;
                write_framed_plist(&mut server_io, &malformed).await;
            });

            let mut client = InstallationProxyClient::new(Idevice::new(Box::new(client_io), "t"));
            let err = client
                .browse(None)
                .await
                .expect_err("non-Complete frame without CurrentList must error");
            server.await.unwrap();
            assert!(
                matches!(err, IdeviceError::UnexpectedResponse(_)),
                "{err:?}"
            );
        }

        // 5) Device error frame propagates typed IdeviceError.
        {
            let (client_io, mut server_io) = tokio::io::duplex(4 * 1024);
            let server = tokio::spawn(async move {
                let _ = read_framed_plist(&mut server_io).await;
                let err_frame = crate::plist!({ "Error": "DeviceLocked" });
                write_framed_plist(&mut server_io, &err_frame).await;
            });

            let mut client = InstallationProxyClient::new(Idevice::new(Box::new(client_io), "t"));
            let err = client
                .browse(None)
                .await
                .expect_err("DeviceLocked error frame must propagate");
            server.await.unwrap();
            assert!(matches!(err, IdeviceError::DeviceLocked), "{err:?}");
        }
    }
}
