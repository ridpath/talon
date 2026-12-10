//! Length-prefixed JSON framing for the listener/implant channel.

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::error::C2Error;
use super::session::Evidence;

const MAX_FRAME: usize = 64 * 1024 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(crate) enum WireMsg {
    Hello {
        fingerprint: String,
        build_id: String,
    },
    Challenge {
        nonce: String,
    },
    Auth {
        nonce: String,
        signature: String,
    },
    AuthOk {
        session_id: u64,
    },
    Denied {
        reason: String,
    },
    TaskPoll,
    NoTask,
    Task {
        id: u64,
        op: String,
        args: serde_json::Value,
    },
    TaskResult {
        id: u64,
        evidence: Evidence,
    },
    Shutdown,
}

pub(crate) async fn write_msg<W>(w: &mut W, msg: &WireMsg) -> Result<(), C2Error>
where
    W: AsyncWrite + Unpin,
{
    let bytes = serde_json::to_vec(msg).map_err(|e| C2Error::Protocol(e.to_string()))?;
    if bytes.len() > u32::MAX as usize {
        return Err(C2Error::Protocol("frame exceeds 4 GiB".to_string()));
    }
    w.write_u32(bytes.len() as u32).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

pub(crate) async fn read_msg<R>(r: &mut R) -> Result<WireMsg, C2Error>
where
    R: AsyncRead + Unpin,
{
    let len = r.read_u32().await? as usize;
    if len > MAX_FRAME {
        return Err(C2Error::Protocol(format!(
            "frame of {len} bytes exceeds the {MAX_FRAME} byte limit"
        )));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).await?;
    serde_json::from_slice(&buf).map_err(|e| C2Error::Protocol(e.to_string()))
}
