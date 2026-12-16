//! Development aid: prints the Capstone detail view of every `.pdata` function
//! of a PE file (or of 16-byte chunks of a raw file with `--raw`) in the line
//! format of the differential script used to compare with Capstone.
//!
//! Usage: `cs_dump <pe-file> <out>` or `cs_dump --raw <file> <out>`.
use carx_disasm::capstone::{disasm_iter, CsInsn, CsOpKind, InsnId};
use std::io::Write;

fn line(i: &CsInsn) -> String {
    let mut s = format!(
        "{:x} {} {} J{} R{}",
        i.address,
        i.size,
        i.id.name(),
        i.groups.jump as u8,
        i.writes_rdx() as u8
    );
    if i.id != InsnId::Other && i.id != InsnId::Nop {
        s += &format!(" n{}", i.operands.len().min(3));
        for o in i.operands.iter().take(3) {
            match &o.kind {
                CsOpKind::Reg(r) => s += &format!(" r:{}:{}", r, o.size),
                CsOpKind::Imm(v) => s += &format!(" i:{}:{}", v, o.size),
                CsOpKind::Mem(m) => {
                    s += &format!(" m:{}:{}:{}:{}", m.base.unwrap_or("None"), m.index.unwrap_or("None"), m.disp, o.size)
                }
            }
        }
    }
    s
}

fn u16le(d: &[u8], o: usize) -> usize {
    u16::from_le_bytes([d[o], d[o + 1]]) as usize
}
fn u32le(d: &[u8], o: usize) -> usize {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]) as usize
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut out = std::io::BufWriter::new(std::fs::File::create(&args[3.min(args.len() - 1)]).unwrap());
    if args[1] == "--raw" {
        let data = std::fs::read(&args[2]).unwrap();
        let mut k = 0;
        while k + 15 < data.len() {
            match disasm_iter(&data[k..k + 16], k as u64) {
                Some(i) => writeln!(out, "{}", line(&i)).unwrap(),
                None => writeln!(out, "{:x} INVALID", k).unwrap(),
            }
            k += 16;
        }
        return;
    }
    let out_path = &args[2];
    let mut out = std::io::BufWriter::new(std::fs::File::create(out_path).unwrap());
    let d = std::fs::read(&args[1]).unwrap();
    let e = u32le(&d, 0x3c);
    let nsec = u16le(&d, e + 6);
    let optsz = u16le(&d, e + 20);
    let opt = e + 24;
    let mut secs = Vec::new();
    for k in 0..nsec {
        let s = opt + optsz + 40 * k;
        secs.push((u32le(&d, s + 12), u32le(&d, s + 8), u32le(&d, s + 16), u32le(&d, s + 20)));
    }
    let rd = |rva: usize, n: usize| -> Vec<u8> {
        for &(va, vs, rs, rp) in &secs {
            if va <= rva && rva < va + vs.max(rs) {
                let o = rva - va;
                let end = (o + n).min(rs);
                let mut b = if o < end { d[rp + o..rp + end].to_vec() } else { Vec::new() };
                b.resize(n, 0);
                return b;
            }
        }
        vec![0; n]
    };
    let exc = u32le(&d, opt + 112 + 24);
    let exc_sz = u32le(&d, opt + 112 + 28);
    let tab = rd(exc, exc_sz);
    for k in 0..exc_sz / 12 {
        let b = u32le(&tab, 12 * k);
        let en = u32le(&tab, 12 * k + 4);
        if b == 0 || en <= b {
            continue;
        }
        writeln!(out, "FUNC {:x} {:x}", b, en).unwrap();
        let code = rd(b, en - b);
        let mut off = 0;
        while off < code.len() {
            match disasm_iter(&code[off..], (b + off) as u64) {
                Some(i) => {
                    writeln!(out, "{}", line(&i)).unwrap();
                    off += i.size as usize;
                }
                None => break,
            }
        }
        if off < code.len() {
            writeln!(out, "STOP {:x}", b + off).unwrap();
        }
    }
}
