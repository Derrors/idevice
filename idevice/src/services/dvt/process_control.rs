//! Process Control service client for iOS instruments protocol.
//!
//! This module provides a client for interacting with the process control service
//! on iOS devices through the instruments protocol. It allows launching, killing,
//! and managing processes on the device.
//!
//! # Example
//! ```rust,no_run
//! use idevice::{
//!     IdeviceError, ReadWrite,
//!     dvt::{process_control::ProcessControlClient, remote_server::RemoteServerClient},
//! };
//!
//! # async fn example<R: ReadWrite + 'static>(your_transport: R) -> Result<(), IdeviceError> {
//! // Create base client (implementation specific)
//! let mut client = RemoteServerClient::new(your_transport);
//!
//! // Create process control client
//! let mut process_control = ProcessControlClient::new(&mut client).await?;
//!
//! // Launch an app
//! let pid = process_control.launch_app(
//!     "com.example.app",
//!     None,       // Environment variables
//!     None,       // Arguments
//!     false,      // Start suspended
//!     true,       // Kill existing
//! ).await?;
//! println!("Launched app with PID: {}", pid);
//!
//! // Disable memory limits
//! process_control.disable_memory_limit(pid).await?;
//!
//! // Kill the app
//! process_control.kill_app(pid).await?;
//!
//! Ok(())
//! # }
//! ```

use plist::{Dictionary, Value};
use tracing::warn;

use super::errors::DvtError;
use crate::{IdeviceError, ReadWrite, dvt::message::AuxValue, obf};

use super::remote_server::{Channel, RemoteServerClient};

/// Client for process control operations on iOS devices
///
/// Provides methods for launching, killing, and managing processes through the
/// instruments protocol. Each instance maintains its own communication channel.
#[derive(Debug)]
pub struct ProcessControlClient<'a, R: ReadWrite> {
    /// The underlying channel for communication
    channel: Channel<'a, R>,
}

fn parse_u64_value(value: &Value) -> Option<u64> {
    match value {
        Value::Integer(v) => v.as_unsigned(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

fn decode_launch_error(
    res: &crate::dvt::message::Message,
) -> Option<crate::utils::ns_error::NsErrorInfo> {
    res.raw_data
        .as_deref()
        .and_then(crate::utils::ns_error::NsErrorInfo::from_archive_bytes)
        .or_else(|| {
            res.data
                .as_ref()
                .and_then(crate::utils::ns_error::NsErrorInfo::from_plist)
        })
}

impl<'a, R: ReadWrite> ProcessControlClient<'a, R> {
    /// Creates a new ProcessControlClient
    ///
    /// # Arguments
    /// * `client` - The base RemoteServerClient to use
    ///
    /// # Returns
    /// * `Ok(ProcessControlClient)` - Connected client instance
    /// * `Err(IdeviceError)` - If channel creation fails
    ///
    /// # Errors
    /// * Propagates errors from channel creation
    pub async fn new(client: &'a mut RemoteServerClient<R>) -> Result<Self, IdeviceError> {
        let channel = client
            .make_channel(obf!("com.apple.instruments.server.services.processcontrol"))
            .await?; // Drop `&mut client` before continuing

        Ok(Self { channel })
    }

    /// Launches an application on the device
    ///
    /// # Arguments
    /// * `bundle_id` - The bundle identifier of the app to launch
    /// * `env_vars` - Optional environment variables dictionary
    /// * `arguments` - Optional launch arguments dictionary
    /// * `start_suspended` - Whether to start the process suspended
    /// * `kill_existing` - Whether to kill existing instances of the app
    ///
    /// # Returns
    /// * `Ok(u64)` - PID of the launched process
    /// * `Err(IdeviceError)` - If launch fails
    ///
    /// # Errors
    /// * `IdeviceError::UnexpectedResponse("unexpected response".into())` if server response is invalid
    /// * Other communication or serialization errors
    pub async fn launch_app(
        &mut self,
        bundle_id: impl Into<String>,
        env_vars: Option<Dictionary>,
        arguments: Option<Dictionary>,
        start_suspended: bool,
        kill_existing: bool,
    ) -> Result<u64, IdeviceError> {
        let options = crate::plist!(dict {
            "StartSuspendedKey": start_suspended,
            "KillExisting": kill_existing
        });
        let env_vars = env_vars.unwrap_or_default();
        let args: Vec<Value> = arguments
            .unwrap_or_default()
            .into_iter()
            .map(|(_, value)| value)
            .collect();
        self.launch_with_options(bundle_id, env_vars, args, options)
            .await
    }

    /// Launches a process with fully customisable options.
    ///
    /// This is a lower-level variant of [`launch_app`](Self::launch_app) that
    /// accepts a pre-built `args` array (`Vec<plist::Value>`) and a custom
    /// `options` dictionary (e.g. `{"StartSuspendedKey": false, "ActivateSuspended": true}`).
    ///
    /// # Arguments
    /// * `bundle_id`  - Bundle identifier of the app to launch
    /// * `env`        - Environment variables
    /// * `args`       - Launch arguments (each element already a `plist::Value::String`)
    /// * `options`    - Launch options dictionary
    ///
    /// # Returns
    /// * `Ok(u64)` - PID of the launched process
    ///
    /// # Errors
    /// * `IdeviceError::Dvt(DvtError::LaunchFailed(info))` when the device returns an `NSError`
    /// * `IdeviceError::UnexpectedResponse` if the reply is neither a PID nor a decodable `NSError`
    pub async fn launch_with_options(
        &mut self,
        bundle_id: impl Into<String>,
        env: Dictionary,
        args: Vec<Value>,
        options: Dictionary,
    ) -> Result<u64, IdeviceError> {
        let res = self
            .channel
            .call_method_with_reply(
                Some(Value::String(
                    "launchSuspendedProcessWithDevicePath:bundleIdentifier:environment:arguments:options:"
                        .into(),
                )),
                Some(vec![
                    AuxValue::archived_value(""),
                    AuxValue::archived_value(bundle_id.into()),
                    AuxValue::archived_value(Value::Dictionary(env)),
                    AuxValue::archived_value(Value::Array(args)),
                    AuxValue::archived_value(Value::Dictionary(options)),
                ]),
            )
            .await?;
        match res.data.as_ref().and_then(parse_u64_value) {
            Some(pid) => Ok(pid),
            None => {
                if let Some(info) = decode_launch_error(&res) {
                    warn!("Launch failed: {info}");
                    return Err(DvtError::LaunchFailed(Box::new(info)).into());
                }
                warn!("PID wasn't parseable: {:?}", res.data);
                Err(IdeviceError::UnexpectedResponse(
                    "expected integer PID in launch app response".into(),
                ))
            }
        }
    }

    /// Kills a running process
    ///
    /// # Arguments
    /// * `pid` - Process ID to kill
    ///
    /// # Returns
    /// * `Ok(())` - If kill request was sent successfully
    /// * `Err(IdeviceError)` - If communication fails
    ///
    /// # Note
    /// This method doesn't wait for confirmation that the process was killed.
    pub async fn kill_app(&mut self, pid: u64) -> Result<(), IdeviceError> {
        self.channel
            .call_method(
                "killPid:".into(),
                Some(vec![AuxValue::U32(pid as u32)]),
                false,
            )
            .await?;

        Ok(())
    }

    /// Disables memory limits for a process
    ///
    /// # Arguments
    /// * `pid` - Process ID to modify
    ///
    /// # Returns
    /// * `Ok(())` - If memory limits were disabled
    /// * `Err(IdeviceError)` - If operation fails
    ///
    /// # Errors
    /// * `IdeviceError::DisableMemoryLimitFailed` if device reports failure
    /// * `IdeviceError::UnexpectedResponse("unexpected response".into())` for invalid responses
    /// * Other communication errors
    pub async fn disable_memory_limit(&mut self, pid: u64) -> Result<(), IdeviceError> {
        let res = self
            .channel
            .call_method_with_reply(
                "requestDisableMemoryLimitsForPid:".into(),
                Some(vec![AuxValue::U32(pid as u32)]),
            )
            .await?;
        match res.data {
            Some(Value::Boolean(b)) => {
                if b {
                    Ok(())
                } else {
                    warn!("Failed to disable memory limit");
                    Err(DvtError::DisableMemoryLimitFailed.into())
                }
            }
            _ => {
                warn!("Did not receive bool response");
                Err(IdeviceError::UnexpectedResponse(
                    "expected boolean in disable memory limit response".into(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dvt::message::{Message, MessageHeader, PayloadHeader};
    use plist::Uid;
    use tokio::io::AsyncWriteExt;

    fn sample_launch_ns_error_archive() -> Vec<u8> {
        let mut err_class = Dictionary::new();
        err_class.insert("$classname".into(), "NSError".into());

        let mut dict_class = Dictionary::new();
        dict_class.insert("$classname".into(), "NSDictionary".into());

        let mut user_info = Dictionary::new();
        user_info.insert("$class".into(), Value::Uid(Uid::new(2)));
        user_info.insert(
            "NS.keys".into(),
            Value::Array(vec![Value::Uid(Uid::new(4))]),
        );
        user_info.insert(
            "NS.objects".into(),
            Value::Array(vec![Value::Uid(Uid::new(5))]),
        );

        let mut ns_err = Dictionary::new();
        ns_err.insert("$class".into(), Value::Uid(Uid::new(3)));
        ns_err.insert("NSCode".into(), Value::Integer(3i64.into()));
        ns_err.insert("NSDomain".into(), Value::Uid(Uid::new(6)));
        ns_err.insert("NSUserInfo".into(), Value::Uid(Uid::new(7)));

        let objects = vec![
            Value::String("$null".into()),                         // 0
            Value::Dictionary(ns_err),                             // 1
            Value::Dictionary(dict_class),                         // 2
            Value::Dictionary(err_class),                          // 3
            Value::String("NSLocalizedDescription".into()),        // 4
            Value::String("RequestDenied".into()),                 // 5
            Value::String("FBSOpenApplicationErrorDomain".into()), // 6
            Value::Dictionary(user_info),                          // 7
        ];

        let mut top = Dictionary::new();
        top.insert("root".into(), Value::Uid(Uid::new(1)));
        let mut archive = Dictionary::new();
        archive.insert("$archiver".into(), "NSKeyedArchiver".into());
        archive.insert("$version".into(), Value::Integer(100000i64.into()));
        archive.insert("$top".into(), Value::Dictionary(top));
        archive.insert("$objects".into(), Value::Array(objects));

        let mut out = Vec::new();
        plist::to_writer_binary(&mut out, &Value::Dictionary(archive)).unwrap();
        out
    }

    #[tokio::test]
    async fn launch_with_options_returns_pid_and_structured_ns_error() {
        let (client_stream, mut server_stream) = tokio::io::duplex(16 * 1024);

        let server = tokio::spawn(async move {
            // 1. Accept make_channel("_requestChannelWithCode:identifier:")
            let open_req = Message::from_reader(&mut server_stream).await.unwrap();
            let open_ack = Message::new(
                MessageHeader::new(0, 1, open_req.message_header.identifier(), 1, 0, false),
                PayloadHeader::new(),
                None,
                None,
            )
            .serialize();
            server_stream.write_all(&open_ack).await.unwrap();

            // 2. First launch: verify options include ActivateSuspended=true, reply with PID 4321
            let launch1 = Message::from_reader(&mut server_stream).await.unwrap();
            let aux = launch1.aux.as_ref().unwrap();
            assert_eq!(aux.values.len(), 5);
            let AuxValue::Array(ref opts_raw) = aux.values[4] else {
                panic!("expected archived options dict");
            };
            let opts = ns_keyed_archive::decode::from_bytes(opts_raw).unwrap();
            let opts_dict = opts.as_dictionary().unwrap();
            assert_eq!(
                opts_dict.get("ActivateSuspended"),
                Some(&Value::Boolean(true))
            );
            assert_eq!(opts_dict.get("KillExisting"), Some(&Value::Boolean(true)));

            let reply1 = Message::new(
                MessageHeader::new(
                    0,
                    1,
                    launch1.message_header.identifier(),
                    1,
                    launch1.message_header.channel,
                    false,
                ),
                PayloadHeader::return_value(),
                None,
                Some(Value::Integer(4321u64.into())),
            )
            .serialize();
            server_stream.write_all(&reply1).await.unwrap();

            // 3. Second launch: reply with raw NSError NSKeyedArchive
            let launch2 = Message::from_reader(&mut server_stream).await.unwrap();
            let err_archive = sample_launch_ns_error_archive();
            let reply2 = Message::build_raw_reply(
                launch2.message_header.channel,
                launch2.message_header.identifier(),
                launch2.message_header.conversation_index(),
                &err_archive,
            );
            server_stream.write_all(&reply2).await.unwrap();
        });

        let mut remote = RemoteServerClient::new(client_stream);
        let mut pc = ProcessControlClient::new(&mut remote).await.unwrap();

        let mut opts = Dictionary::new();
        opts.insert("StartSuspendedKey".into(), Value::Boolean(false));
        opts.insert("ActivateSuspended".into(), Value::Boolean(true));
        opts.insert("KillExisting".into(), Value::Boolean(true));

        let pid = pc
            .launch_with_options("com.example.wda", Dictionary::new(), vec![], opts.clone())
            .await
            .unwrap();
        assert_eq!(pid, 4321);

        let err = pc
            .launch_with_options("com.example.wda", Dictionary::new(), vec![], opts)
            .await
            .unwrap_err();
        match err {
            IdeviceError::Dvt(DvtError::LaunchFailed(info)) => {
                assert_eq!(info.code, Some(3));
                assert_eq!(
                    info.domain.as_deref(),
                    Some("FBSOpenApplicationErrorDomain")
                );
                assert_eq!(info.localized_description.as_deref(), Some("RequestDenied"));
            }
            other => panic!("expected DvtError::LaunchFailed, got {other:?}"),
        }

        server.await.unwrap();
    }
}
