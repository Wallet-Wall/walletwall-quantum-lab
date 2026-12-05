//! The batch protocol `wwcv-batch/0.1`: one JSON file of operations in, one JSON file of results
//! out, for one implementation. Every byte string is lower-case hexadecimal.
//!
//! Operation fields: `id`; `alg` (`ML-DSA` or `SLH-DSA`); `param`; `op` (`keygen`, `sign` or
//! `verify`); `interface` (`external` by default, `internal`, or `mu` for ML-DSA); optional
//! `prehash` (a name from `prehash::NAMES`); `seed` (ML-DSA keygen) or `skSeed`, `skPrf`, `pkSeed`
//! (SLH-DSA keygen); `sk`, `message`, `context` and `rnd` (ML-DSA, 32 bytes, absent = zeros) or
//! `addrnd` (SLH-DSA, n bytes, absent = deterministic) for `sign`; `pk`, `message`, `context` and
//! `signature` for `verify`.
//!
//! Result fields: `id`; `status` (`ok`, `unsupported` or `error`); `detail`; for keygen `pk` and
//! `sk`; for sign `signature`; for verify `valid`.

use crate::{Fail, Interface, hexs, mldsa, slhdsa};
use serde_json::{Map, Value, json};

pub const PROTOCOL: &str = "wwcv-batch/0.1";

fn field<'a>(op: &'a Value, name: &str) -> Option<&'a str> {
    op.get(name).and_then(Value::as_str)
}

fn bytes(op: &Value, name: &str) -> Result<Vec<u8>, String> {
    hexs::decode(field(op, name).ok_or_else(|| format!("missing field {name}"))?)
}

fn opt_bytes(op: &Value, name: &str) -> Result<Option<Vec<u8>>, String> {
    match op.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => hexs::decode(s).map(Some),
        Some(_) => Err(format!("field {name} must be a hex string")),
    }
}

fn result(id: &str, status: &str, detail: &str) -> Map<String, Value> {
    let mut m = Map::new();
    m.insert("id".into(), json!(id));
    m.insert("status".into(), json!(status));
    m.insert("detail".into(), json!(detail));
    m
}

fn from_fail(id: &str, f: Fail) -> Map<String, Value> {
    match f {
        Fail::Unsupported(d) => result(id, "unsupported", &d),
        Fail::Error(d) => result(id, "error", &d),
    }
}

fn run_one(implementation: &str, op: &Value) -> Result<Map<String, Value>, String> {
    let id = field(op, "id").unwrap_or("").to_string();
    let alg = field(op, "alg").ok_or("missing field alg")?;
    let kind = field(op, "op").ok_or("missing field op")?;
    let param = field(op, "param").ok_or("missing field param")?;
    let iface = match field(op, "interface") {
        None => Interface::External,
        Some(s) => Interface::parse(s).ok_or_else(|| format!("unknown interface {s}"))?,
    };
    let prehash = field(op, "prehash");
    let ctx = opt_bytes(op, "context")?.unwrap_or_default();
    match (alg, kind) {
        ("ML-DSA", "keygen") => {
            let p = mldsa::Param::parse(param).ok_or_else(|| format!("unknown param {param}"))?;
            let seed: [u8; 32] = bytes(op, "seed")?
                .try_into()
                .map_err(|_| "seed must be 32 bytes".to_string())?;
            Ok(match mldsa::keygen(implementation, p, &seed) {
                Ok((pk, sk)) => {
                    let mut m = result(&id, "ok", "");
                    m.insert("pk".into(), json!(hexs::encode(&pk)));
                    m.insert("sk".into(), json!(hexs::encode(&sk)));
                    m
                }
                Err(f) => from_fail(&id, f),
            })
        }
        ("ML-DSA", "sign") => {
            let p = mldsa::Param::parse(param).ok_or_else(|| format!("unknown param {param}"))?;
            let rnd: [u8; 32] = match opt_bytes(op, "rnd")? {
                None => [0u8; 32],
                Some(r) => r
                    .try_into()
                    .map_err(|_| "rnd must be 32 bytes".to_string())?,
            };
            let (sk, msg) = (bytes(op, "sk")?, bytes(op, "message")?);
            let i = mldsa::SignInput {
                iface,
                prehash,
                msg: &msg,
                ctx: &ctx,
                rnd,
            };
            Ok(match mldsa::sign(implementation, p, &sk, &i) {
                Ok(sig) => {
                    let mut m = result(&id, "ok", "");
                    m.insert("signature".into(), json!(hexs::encode(&sig)));
                    m
                }
                Err(f) => from_fail(&id, f),
            })
        }
        ("ML-DSA", "verify") => {
            let p = mldsa::Param::parse(param).ok_or_else(|| format!("unknown param {param}"))?;
            let (pk, msg, sig) = (
                bytes(op, "pk")?,
                bytes(op, "message")?,
                bytes(op, "signature")?,
            );
            let i = mldsa::VerifyInput {
                iface,
                prehash,
                msg: &msg,
                ctx: &ctx,
                sig: &sig,
            };
            Ok(match mldsa::verify(implementation, p, &pk, &i) {
                Ok(v) => {
                    let mut m = result(&id, "ok", &v.detail);
                    m.insert("valid".into(), json!(v.valid));
                    m
                }
                Err(f) => from_fail(&id, f),
            })
        }
        ("SLH-DSA", "keygen") => {
            let p = slhdsa::Param::parse(param).ok_or_else(|| format!("unknown param {param}"))?;
            let (a, b, c) = (
                bytes(op, "skSeed")?,
                bytes(op, "skPrf")?,
                bytes(op, "pkSeed")?,
            );
            if [a.len(), b.len(), c.len()] != [p.n(); 3] {
                return Ok(result(&id, "error", "seed length"));
            }
            Ok(match slhdsa::keygen(implementation, p, [&a, &b, &c]) {
                Ok((pk, sk)) => {
                    let mut m = result(&id, "ok", "");
                    m.insert("pk".into(), json!(hexs::encode(&pk)));
                    m.insert("sk".into(), json!(hexs::encode(&sk)));
                    m
                }
                Err(f) => from_fail(&id, f),
            })
        }
        ("SLH-DSA", "sign") => {
            let p = slhdsa::Param::parse(param).ok_or_else(|| format!("unknown param {param}"))?;
            let (sk, msg) = (bytes(op, "sk")?, bytes(op, "message")?);
            let addrnd = opt_bytes(op, "addrnd")?;
            let i = slhdsa::SignInput {
                iface,
                prehash,
                msg: &msg,
                ctx: &ctx,
                addrnd: addrnd.as_deref(),
            };
            Ok(match slhdsa::sign(implementation, p, &sk, &i) {
                Ok(sig) => {
                    let mut m = result(&id, "ok", "");
                    m.insert("signature".into(), json!(hexs::encode(&sig)));
                    m
                }
                Err(f) => from_fail(&id, f),
            })
        }
        ("SLH-DSA", "verify") => {
            let p = slhdsa::Param::parse(param).ok_or_else(|| format!("unknown param {param}"))?;
            let (pk, msg, sig) = (
                bytes(op, "pk")?,
                bytes(op, "message")?,
                bytes(op, "signature")?,
            );
            let i = slhdsa::VerifyInput {
                iface,
                prehash,
                msg: &msg,
                ctx: &ctx,
                sig: &sig,
            };
            Ok(match slhdsa::verify(implementation, p, &pk, &i) {
                Ok(v) => {
                    let mut m = result(&id, "ok", &v.detail);
                    m.insert("valid".into(), json!(v.valid));
                    m
                }
                Err(f) => from_fail(&id, f),
            })
        }
        _ => Err(format!("unknown operation {alg}/{kind}")),
    }
}

/// Run every operation of a request with one implementation. A malformed operation becomes an
/// `error` result naming the problem; it never stops the batch.
pub fn run(implementation: &str, request: &Value) -> Result<Value, String> {
    if !crate::IMPLEMENTATIONS.contains(&implementation) {
        return Err(format!("unknown implementation {implementation}"));
    }
    if request.get("protocol").and_then(Value::as_str) != Some(PROTOCOL) {
        return Err(format!("request protocol must be {PROTOCOL}"));
    }
    let ops = request
        .get("ops")
        .and_then(Value::as_array)
        .ok_or("request has no ops array")?;
    let mut results = Vec::with_capacity(ops.len());
    for op in ops {
        let id = field(op, "id").unwrap_or("");
        let r = match std::panic::catch_unwind(|| run_one(implementation, op)) {
            Ok(Ok(m)) => m,
            Ok(Err(e)) => result(id, "error", &format!("malformed operation: {e}")),
            Err(payload) => {
                let why = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                result(id, "error", &format!("the implementation panicked: {why}"))
            }
        };
        results.push(Value::Object(r));
    }
    Ok(json!({
        "protocol": PROTOCOL,
        "implementation": implementation,
        "results": results,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keygen_sign_verify_round_trip_and_errors() {
        let req = json!({"protocol": PROTOCOL, "ops": [
            {"id": "k", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "keygen", "seed": "00".repeat(32)},
            {"id": "bad", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "keygen", "seed": "00"},
            {"id": "u", "alg": "SLH-DSA", "param": "SLH-DSA-SHA2-128f", "op": "keygen",
             "skSeed": "01".repeat(16), "skPrf": "02".repeat(16), "pkSeed": "03".repeat(16)},
        ]});
        let out = run("libcrux-portable", &req).expect("run");
        let r = out["results"].as_array().expect("results");
        assert_eq!(r[0]["status"], "ok");
        assert_eq!(r[1]["status"], "error");
        assert_eq!(r[2]["status"], "unsupported");
        let sk = r[0]["sk"].as_str().expect("sk").to_string();
        let pk = r[0]["pk"].as_str().expect("pk").to_string();
        let req2 = json!({"protocol": PROTOCOL, "ops": [
            {"id": "s", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "sign", "sk": sk, "message": "6d", "context": ""},
        ]});
        let sig = run("rustcrypto", &req2).expect("run")["results"][0]["signature"]
            .as_str()
            .expect("sig")
            .to_string();
        let req3 = json!({"protocol": PROTOCOL, "ops": [
            {"id": "v", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "verify", "pk": pk, "message": "6d", "signature": sig},
            {"id": "w", "alg": "ML-DSA", "param": "ML-DSA-44", "op": "verify", "pk": pk, "message": "6e", "signature": sig},
        ]});
        let v = run("integritychain", &req3).expect("run");
        assert_eq!(v["results"][0]["valid"], true);
        assert_eq!(v["results"][1]["valid"], false);
        assert!(run("nope", &req3).is_err());
    }
}
