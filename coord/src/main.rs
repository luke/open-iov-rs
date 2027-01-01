//! CLI entrypoint for `vgpu-rs-coord` (open-iov-rs Phase 2 Elastic VRAM Coordinator).

#![allow(clippy::std_instead_of_core, clippy::alloc_instead_of_core)]

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use vgpu_coord::sysfs::SysfsBackend;
use vgpu_coord::transport::{serve_unix, serve_vsock};
use vgpu_coord::{CoordError, Coordinator, RegisterParams, parse_size_mb};

fn usage() {
    eprintln!(
        "Usage: vgpu-rs-coord [--sysfs-root <dir>] [--state-file <path>] <cmd> [args]\n\
         Commands:\n\
           register <uuid> [--name <n>] [--priority <i32>] [--max-vram <size>]\n\
                           [--idle-timeout <sec>] [--guest-cid <cid>] [--no-preempt]\n\
                           [--force-evict] [--guest-pause-cmd <cmd>] [--guest-resume-cmd <cmd>]\n\
           request  <uuid> <size>\n\
           release  <uuid>\n\
           heartbeat <uuid>\n\
           sweep\n\
           status\n\
           serve    (--unix <path> | --vsock-port <port>) [--sweep-interval <sec>]"
    );
}

fn next_val(args: &[String], idx: &mut usize, flag: &str) -> Result<String, CoordError> {
    let next = idx.saturating_add(1);
    let val = args
        .get(next)
        .ok_or_else(|| CoordError::new("EINVAL", format!("missing value for {flag}")))?;
    *idx = next;
    Ok(val.clone())
}

fn parse_register_args(args: &[String], start: usize) -> Result<RegisterParams, CoordError> {
    let mut i = start;
    let uuid = args
        .get(i)
        .ok_or_else(|| CoordError::new("EINVAL", "register requires <uuid>"))?
        .clone();
    i = i.saturating_add(1);
    let mut params = RegisterParams {
        uuid,
        name: None,
        priority: 10,
        max_vram_mb: 8192,
        idle_timeout_s: 0,
        preemptible: true,
        force_evict_on_timeout: false,
        guest_cid: None,
        guest_pause_cmd: None,
        guest_resume_cmd: None,
        allow_hooks: true,
    };
    while let Some(flag) = args.get(i).map(String::as_str) {
        match flag {
            "--name" => params.name = Some(next_val(args, &mut i, flag)?),
            "--priority" => {
                let v = next_val(args, &mut i, flag)?;
                params.priority = v
                    .parse::<i32>()
                    .map_err(|_| CoordError::new("EINVAL", "invalid --priority"))?;
            }
            "--max-vram" => {
                params.max_vram_mb = parse_size_mb(&next_val(args, &mut i, flag)?)?;
            }
            "--idle-timeout" => {
                let v = next_val(args, &mut i, flag)?;
                params.idle_timeout_s = v
                    .parse::<u64>()
                    .map_err(|_| CoordError::new("EINVAL", "invalid --idle-timeout"))?;
            }
            "--guest-cid" => {
                let v = next_val(args, &mut i, flag)?;
                params.guest_cid = Some(
                    v.parse::<u32>()
                        .map_err(|_| CoordError::new("EINVAL", "invalid --guest-cid"))?,
                );
            }
            "--no-preempt" => params.preemptible = false,
            "--force-evict" => params.force_evict_on_timeout = true,
            "--guest-pause-cmd" => {
                params.guest_pause_cmd = Some(next_val(args, &mut i, flag)?);
            }
            "--guest-resume-cmd" => {
                params.guest_resume_cmd = Some(next_val(args, &mut i, flag)?);
            }
            other => {
                return Err(CoordError::new("EINVAL", format!("unknown option {other:?}")));
            }
        }
        i = i.saturating_add(1);
    }
    Ok(params)
}

fn run_serve(coord: Coordinator<SysfsBackend>, args: &[String], start: usize) -> Result<(), CoordError> {
    let mut i = start;
    let mut unix_path: Option<PathBuf> = None;
    let mut vsock_port: Option<u32> = None;
    let mut sweep_interval: u64 = 5;
    while let Some(flag) = args.get(i).map(String::as_str) {
        match flag {
            "--unix" => unix_path = Some(PathBuf::from(next_val(args, &mut i, flag)?)),
            "--vsock-port" => {
                let v = next_val(args, &mut i, flag)?;
                vsock_port = Some(
                    v.parse::<u32>()
                        .map_err(|_| CoordError::new("EINVAL", "invalid --vsock-port"))?,
                );
            }
            "--sweep-interval" => {
                let v = next_val(args, &mut i, flag)?;
                sweep_interval = v
                    .parse::<u64>()
                    .map_err(|_| CoordError::new("EINVAL", "invalid --sweep-interval"))?;
            }
            other => {
                return Err(CoordError::new("EINVAL", format!("unknown option {other:?}")));
            }
        }
        i = i.saturating_add(1);
    }
    let coord_arc = Arc::new(coord);
    let stop = Arc::new(AtomicBool::new(false));
    match (unix_path, vsock_port) {
        (Some(path), None) => serve_unix(&coord_arc, &path, sweep_interval, &stop),
        (None, Some(port)) => serve_vsock(&coord_arc, port, sweep_interval, &stop),
        _ => Err(CoordError::new(
            "EINVAL",
            "serve requires exactly one of --unix <path> or --vsock-port <port>",
        )),
    }
}

fn run() -> Result<Option<String>, CoordError> {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut sysfs_root = PathBuf::from("/sys/bus/mdev/devices");
    let mut state_file = PathBuf::from("/run/vgpu-rs-coord.state");

    let mut i: usize = 0;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--sysfs-root" => {
                sysfs_root = PathBuf::from(next_val(&args, &mut i, "--sysfs-root")?);
            }
            "--state-file" => {
                state_file = PathBuf::from(next_val(&args, &mut i, "--state-file")?);
            }
            "-h" | "--help" => {
                usage();
                return Ok(None);
            }
            _ => break,
        }
        i = i.saturating_add(1);
    }

    let Some(cmd) = args.get(i).map(String::as_str) else {
        usage();
        return Err(CoordError::new("EINVAL", "missing subcommand"));
    };
    i = i.saturating_add(1);

    let coord = Coordinator::new(SysfsBackend::new(&sysfs_root), Some(state_file))?;

    match cmd {
        "register" => coord.register(parse_register_args(&args, i)?).map(Some),
        "request" => {
            let uuid = args
                .get(i)
                .ok_or_else(|| CoordError::new("EINVAL", "request requires <uuid> <size>"))?;
            let size = args
                .get(i.saturating_add(1))
                .ok_or_else(|| CoordError::new("EINVAL", "request requires <uuid> <size>"))?;
            coord.request_vram(uuid, parse_size_mb(size)?).map(Some)
        }
        "release" => {
            let uuid = args
                .get(i)
                .ok_or_else(|| CoordError::new("EINVAL", "release requires <uuid>"))?;
            coord.release_vram(uuid).map(Some)
        }
        "heartbeat" => {
            let uuid = args
                .get(i)
                .ok_or_else(|| CoordError::new("EINVAL", "heartbeat requires <uuid>"))?;
            coord.heartbeat(uuid).map(Some)
        }
        "sweep" => coord.sweep_idle().map(Some),
        "status" => coord.status(None).map(Some),
        "serve" => {
            run_serve(coord, &args, i)?;
            Ok(None)
        }
        other => Err(CoordError::new("EINVAL", format!("unknown subcommand {other:?}"))),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(Some(json)) => {
            println!("{json}");
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{}", err.to_json());
            ExitCode::FAILURE
        }
    }
}
