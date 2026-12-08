//! Prints the variable-length layout table as one machine-readable line per
//! type, so `tools/oracle/probe_types.py` can drive the DLL with exactly the
//! same geometry.
//!
//! Format: `type fixed_len scale padded adjust forced=[off:val,...] len=[off:width,...] ptr=[off,...]`

// Pedantic lints target the library; tests and examples munge bits on purpose.
#![allow(clippy::pedantic)]
use blf::record::{LenWidth, blob_layout};

fn main() {
    let mut types: Vec<u32> = (0u32..=200).collect();
    types.retain(|t| blob_layout(*t).is_some());
    for t in types {
        let l = blob_layout(t).expect("layout");
        let forced = l
            .forced
            .iter()
            .map(|(o, v)| format!("{o}:{v}"))
            .collect::<Vec<_>>()
            .join(",");
        let lens = l
            .lengths
            .iter()
            .map(|(o, w)| {
                format!(
                    "{o}:{}",
                    match w {
                        LenWidth::U16 => 2,
                        LenWidth::U32 => 4,
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let ptrs = l
            .ptrs
            .iter()
            .map(|o| o.to_string())
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "{t} {} {} {} {} forced=[{}] len=[{}] ptr=[{}]",
            l.fixed_len,
            l.len_scale,
            u8::from(l.padded),
            l.size_adjust,
            forced,
            lens,
            ptrs
        );
    }
}
