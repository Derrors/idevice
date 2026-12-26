// Jackson Coxson
//! Device info service - Query device information via DVT

use plist::Value;

use super::message::AuxValue;
use super::remote_server::{Channel, RemoteServerClient};
use crate::{IdeviceError, ReadWrite, obf};

/// Client for querying device information
#[derive(Debug)]
pub struct DeviceInfoClient<'a, R: ReadWrite> {
    channel: Channel<'a, R>,
}

/// Seconds between the Unix epoch (1970-01-01T00:00:00Z) and Apple's Core
/// Foundation / `NSDate` reference date (2001-01-01T00:00:00Z).
const APPLE_REFERENCE_EPOCH_SECS: u64 = 978_307_200;

fn apple_seconds_to_date(secs: f64) -> Option<plist::Date> {
    if !secs.is_finite() {
        return None;
    }
    let apple_epoch = std::time::SystemTime::UNIX_EPOCH
        .checked_add(std::time::Duration::from_secs(APPLE_REFERENCE_EPOCH_SECS))?;
    let system_time = if secs >= 0.0 {
        let d = std::time::Duration::try_from_secs_f64(secs).ok()?;
        apple_epoch.checked_add(d)?
    } else {
        let d = std::time::Duration::try_from_secs_f64(-secs).ok()?;
        apple_epoch.checked_sub(d)?
    };
    Some(plist::Date::from(system_time))
}

fn parse_start_date(val: &Value) -> Option<plist::Date> {
    match val {
        Value::Date(d) => Some(*d),
        Value::Real(r) => apple_seconds_to_date(*r),
        Value::Integer(i) => i.as_signed().and_then(|s| apple_seconds_to_date(s as f64)),
        // `ns-keyed-archive` leaves archived `NSDate` objects as a dictionary
        // carrying `NS.time` (seconds since 2001-01-01T00:00:00Z).
        Value::Dictionary(d) => match d.get("NS.time")? {
            Value::Real(r) => apple_seconds_to_date(*r),
            Value::Integer(i) => i.as_signed().and_then(|s| apple_seconds_to_date(s as f64)),
            _ => None,
        },
        _ => None,
    }
}

fn parse_running_processes(data: Value) -> Result<Vec<RunningProcess>, IdeviceError> {
    let arr = data
        .into_array()
        .ok_or_else(|| IdeviceError::UnexpectedResponse("expected array".into()))?;

    let mut result = Vec::new();
    for item in arr {
        if let Some(dict) = item.into_dictionary() {
            let pid = dict
                .get("pid")
                .and_then(|v| match v {
                    Value::Integer(i) => i.as_unsigned(),
                    _ => None,
                })
                .unwrap_or(0) as u32;
            let name = dict
                .get("name")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            let real_app_name = dict
                .get("realAppName")
                .and_then(|v| v.as_string())
                .unwrap_or("")
                .to_string();
            let is_application = dict
                .get("isApplication")
                .and_then(|v| v.as_boolean())
                .unwrap_or(false);
            let start_page_count = dict
                .get("startPageCount")
                .and_then(|v| match v {
                    Value::Integer(i) => i.as_unsigned(),
                    _ => None,
                })
                .unwrap_or(0);
            let start_date = dict.get("startDate").and_then(parse_start_date);
            result.push(RunningProcess {
                pid,
                name,
                real_app_name,
                is_application,
                start_page_count,
                start_date,
            });
        }
    }
    Ok(result)
}

/// A running process on the device
#[derive(Debug, Clone)]
pub struct RunningProcess {
    pub pid: u32,
    pub name: String,
    pub real_app_name: String,
    pub is_application: bool,
    pub start_page_count: u64,
    pub start_date: Option<plist::Date>,
}

impl<'a, R: ReadWrite> DeviceInfoClient<'a, R> {
    pub async fn new(client: &'a mut RemoteServerClient<R>) -> Result<Self, IdeviceError> {
        let channel = client
            .make_channel(obf!("com.apple.instruments.server.services.deviceinfo"))
            .await?;
        Ok(Self { channel })
    }

    /// Read the reply message
    async fn read_reply(&mut self) -> Result<Value, IdeviceError> {
        let msg = self.channel.read_message().await?;
        msg.data
            .ok_or_else(|| IdeviceError::UnexpectedResponse("no data in reply".into()))
    }

    /// Returns the list of running processes
    pub async fn running_processes(&mut self) -> Result<Vec<RunningProcess>, IdeviceError> {
        self.channel
            .call_method(Some(Value::String("runningProcesses".into())), None, true)
            .await?;
        let data = self.read_reply().await?;
        parse_running_processes(data)
    }

    /// Returns the executable name for the given PID
    pub async fn execname_for_pid(&mut self, pid: u32) -> Result<String, IdeviceError> {
        self.channel
            .call_method(
                Some(Value::String("execnameForPid:".into())),
                Some(vec![AuxValue::archived_value(Value::Integer(
                    (pid as i64).into(),
                ))]),
                true,
            )
            .await?;
        let data = self.read_reply().await?;
        Ok(data.into_string().unwrap_or_default())
    }

    /// Returns whether the given PID is currently running
    pub async fn is_running_pid(&mut self, pid: u32) -> Result<bool, IdeviceError> {
        self.channel
            .call_method(
                Some(Value::String("isRunningPid:".into())),
                Some(vec![AuxValue::archived_value(Value::Integer(
                    (pid as i64).into(),
                ))]),
                true,
            )
            .await?;
        let data = self.read_reply().await?;
        Ok(data.as_boolean().unwrap_or(false))
    }

    /// Returns hardware information about the device
    pub async fn hardware_information(&mut self) -> Result<plist::Dictionary, IdeviceError> {
        self.channel
            .call_method(
                Some(Value::String("hardwareInformation".into())),
                None,
                true,
            )
            .await?;
        let data = self.read_reply().await?;
        data.into_dictionary()
            .ok_or_else(|| IdeviceError::UnexpectedResponse("expected dictionary".into()))
    }

    /// Returns network information about the device
    pub async fn network_information(&mut self) -> Result<plist::Dictionary, IdeviceError> {
        self.channel
            .call_method(Some(Value::String("networkInformation".into())), None, true)
            .await?;
        let data = self.read_reply().await?;
        data.into_dictionary()
            .ok_or_else(|| IdeviceError::UnexpectedResponse("expected dictionary".into()))
    }

    /// Returns the mach kernel name
    pub async fn mach_kernel_name(&mut self) -> Result<String, IdeviceError> {
        self.channel
            .call_method(Some(Value::String("machKernelName".into())), None, true)
            .await?;
        let data = self.read_reply().await?;
        Ok(data.into_string().unwrap_or_default())
    }

    /// Returns the list of sysmon process attribute names
    pub async fn sysmon_process_attributes(&mut self) -> Result<Vec<String>, IdeviceError> {
        self.channel
            .call_method(
                Some(Value::String("sysmonProcessAttributes".into())),
                None,
                true,
            )
            .await?;
        let data = self.read_reply().await?;
        let arr = data
            .into_array()
            .ok_or_else(|| IdeviceError::UnexpectedResponse("expected array".into()))?;
        Ok(arr.into_iter().filter_map(|v| v.into_string()).collect())
    }

    /// Returns the list of sysmon system attribute names
    pub async fn sysmon_system_attributes(&mut self) -> Result<Vec<String>, IdeviceError> {
        self.channel
            .call_method(
                Some(Value::String("sysmonSystemAttributes".into())),
                None,
                true,
            )
            .await?;
        let data = self.read_reply().await?;
        let arr = data
            .into_array()
            .ok_or_else(|| IdeviceError::UnexpectedResponse("expected array".into()))?;
        Ok(arr.into_iter().filter_map(|v| v.into_string()).collect())
    }

    /// Lists directory contents at the given path
    pub async fn directory_listing(&mut self, path: &str) -> Result<Vec<String>, IdeviceError> {
        self.channel
            .call_method(
                Some(Value::String("directoryListingForPath:".into())),
                Some(vec![AuxValue::archived_value(Value::String(
                    path.to_string(),
                ))]),
                true,
            )
            .await?;
        let data = self.read_reply().await?;
        let arr = data
            .into_array()
            .ok_or_else(|| IdeviceError::UnexpectedResponse("expected array".into()))?;
        Ok(arr.into_iter().filter_map(|v| v.into_string()).collect())
    }

    /// Returns the username for the given UID
    pub async fn name_for_uid(&mut self, uid: u32) -> Result<String, IdeviceError> {
        self.channel
            .call_method(
                Some(Value::String("nameForUID:".into())),
                Some(vec![AuxValue::I64(uid as i64)]),
                true,
            )
            .await?;
        let data = self.read_reply().await?;
        Ok(data.into_string().unwrap_or_default())
    }

    /// Returns the group name for the given GID
    pub async fn name_for_gid(&mut self, gid: u32) -> Result<String, IdeviceError> {
        self.channel
            .call_method(
                Some(Value::String("nameForGID:".into())),
                Some(vec![AuxValue::I64(gid as i64)]),
                true,
            )
            .await?;
        let data = self.read_reply().await?;
        Ok(data.into_string().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    #[test]
    fn running_processes_parses_start_date_from_date_ns_time_and_scalars() {
        let direct_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let direct_date = plist::Date::from(direct_time);

        // NSKeyedArchive-decoded NSDate dictionary: `NS.time` seconds since 2001-01-01T00:00:00Z.
        let mut ns_date_real = plist::Dictionary::new();
        ns_date_real.insert("NS.time".into(), Value::Real(750_000_000.5));
        let mut ns_date_int = plist::Dictionary::new();
        ns_date_int.insert("NS.time".into(), Value::Integer((-10i64).into()));

        let mut p1 = plist::Dictionary::new();
        p1.insert("pid".into(), Value::Integer(101u64.into()));
        p1.insert("name".into(), Value::String("Safari".into()));
        p1.insert("realAppName".into(), Value::String("MobileSafari".into()));
        p1.insert("isApplication".into(), Value::Boolean(true));
        p1.insert("startPageCount".into(), Value::Integer(42u64.into()));
        p1.insert("startDate".into(), Value::Date(direct_date));

        let mut p2 = plist::Dictionary::new();
        p2.insert("pid".into(), Value::Integer(202u64.into()));
        p2.insert("name".into(), Value::String("SpringBoard".into()));
        p2.insert("startDate".into(), Value::Dictionary(ns_date_real));

        let mut p3 = plist::Dictionary::new();
        p3.insert("pid".into(), Value::Integer(303u64.into()));
        p3.insert("name".into(), Value::String("Legacy".into()));
        p3.insert("startDate".into(), Value::Dictionary(ns_date_int));

        let mut p4 = plist::Dictionary::new();
        p4.insert("pid".into(), Value::Integer(404u64.into()));
        p4.insert("name".into(), Value::String("NoDate".into()));

        let mut p5 = plist::Dictionary::new();
        p5.insert("pid".into(), Value::Integer(505u64.into()));
        p5.insert("name".into(), Value::String("BadFloat".into()));
        p5.insert("startDate".into(), Value::Real(f64::NAN));

        let procs = parse_running_processes(Value::Array(vec![
            Value::Dictionary(p1),
            Value::Dictionary(p2),
            Value::Dictionary(p3),
            Value::Dictionary(p4),
            Value::Dictionary(p5),
        ]))
        .expect("running_processes parse must succeed");

        assert_eq!(procs.len(), 5);
        assert_eq!(procs[0].pid, 101);
        assert_eq!(procs[0].start_date, Some(direct_date));

        let expected_p2 = UNIX_EPOCH
            + Duration::from_secs(APPLE_REFERENCE_EPOCH_SECS + 750_000_000)
            + Duration::from_millis(500);
        assert_eq!(
            procs[1].start_date.map(SystemTime::from),
            Some(expected_p2),
            "NS.time real must convert using Apple 2001 reference epoch"
        );

        let expected_p3 = UNIX_EPOCH + Duration::from_secs(APPLE_REFERENCE_EPOCH_SECS - 10);
        assert_eq!(
            procs[2].start_date.map(SystemTime::from),
            Some(expected_p3),
            "negative NS.time integer must convert before 2001 epoch"
        );

        assert_eq!(procs[3].start_date, None);
        assert_eq!(procs[4].start_date, None);
    }
}
