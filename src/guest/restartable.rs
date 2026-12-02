//! Which registers an interrupted instruction may have left half-written.
//!
//! An interrupt can be taken partway through an instruction that loads several registers (e.g.
//! `ldp q0, q1, [x1]` or `ld1 {v0.4s-v3.4s}, [x2]`): the exception returns to the instruction,
//! which runs again from the start, and meanwhile the registers it loads are UNKNOWN (Arm ARM,
//! "Restartable instructions"). Apple's cores do leave some of them loaded, so a thread preempted
//! there has registers it can't have at that instruction otherwise, though they make no
//! difference: running it again overwrites them.

/// Registers an instruction loads, as bitmasks of their numbers.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Loaded {
    /// x0-x30.
    pub x: u32,
    /// q0-q31.
    pub q: u32,
}

/// The registers `instruction` loads that an interrupt partway through it may have left loaded:
/// those of the loads of several registers, other than ones it addresses memory with.
pub(crate) fn interrupted_loads(instruction: u32) -> Loaded {
    let rt = instruction & 0x1f;
    let rn = (instruction >> 5) & 0x1f;

    // Load pair (ldp, ldnp, ldpsw), of general purpose or SIMD&FP registers: x x 1 0 1 V 0 x x 1.
    if instruction & 0x3a40_0000 == 0x2840_0000 {
        let rt2 = (instruction >> 10) & 0x1f;
        let simd = instruction & (1 << 26) != 0;
        let registers = (1u32 << rt) | (1u32 << rt2);
        return match simd {
            true => Loaded { x: 0, q: registers },
            // Register 31 is xzr here, and sp as the base.
            false => Loaded {
                x: registers & !(1 << 31) & !(1 << rn),
                q: 0,
            },
        };
    }

    // AdvSIMD load multiple structures (ld1-ld4), with or without post-index:
    // 0 Q 0 0 1 1 0 0 0 1 0 / 0 Q 0 0 1 1 0 0 1 1 0.
    if instruction & 0xbf60_0000 == 0x0c40_0000 {
        let count = match (instruction >> 12) & 0xf {
            0b0000 | 0b0010 => 4,
            0b0100 | 0b0110 => 3,
            0b1000 | 0b1010 => 2,
            _ => 1,
        };
        return vector_registers(rt, count);
    }

    // AdvSIMD load single structure (ld1-ld4 to one lane, and ld1r-ld4r), with or without
    // post-index: 0 Q 0 0 1 1 0 1 0 1 / 0 Q 0 0 1 1 0 1 1 1.
    if instruction & 0xbf40_0000 == 0x0d40_0000 {
        let opcode0 = (instruction >> 13) & 1;
        let r = (instruction >> 21) & 1;
        return vector_registers(rt, (opcode0 << 1 | r) + 1);
    }

    Loaded::default()
}

/// `count` consecutive vector registers from `first` (wrapping around from v31 to v0), if more
/// than one: loading one register isn't interrupted partway.
fn vector_registers(first: u32, count: u32) -> Loaded {
    if count < 2 {
        return Loaded::default();
    }
    let q = (0..count).fold(0, |q, i| q | 1u32 << ((first + i) % 32));
    Loaded { x: 0, q }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(registers: &[u32]) -> Loaded {
        Loaded {
            x: 0,
            q: registers.iter().fold(0, |q, r| q | 1 << r),
        }
    }

    fn x(registers: &[u32]) -> Loaded {
        Loaded {
            x: registers.iter().fold(0, |x, r| x | 1 << r),
            q: 0,
        }
    }

    #[test]
    fn loads_of_several_registers() {
        // ldp q0, q1, [x1]
        assert_eq!(interrupted_loads(0xad40_0420), q(&[0, 1]));
        // ldp q0, q1, [sp]
        assert_eq!(interrupted_loads(0xad40_07e0), q(&[0, 1]));
        // ld1 {v0.4s-v3.4s}, [x2], #64
        assert_eq!(interrupted_loads(0x4cdf_2840), q(&[0, 1, 2, 3]));
        // ld2 {v30.16b, v31.16b}, [x0]
        assert_eq!(interrupted_loads(0x4c40_801e), q(&[30, 31]));
        // ld4 {v31.4s-v2.4s}, [x0]: wraps around.
        assert_eq!(interrupted_loads(0x4c40_081f), q(&[31, 0, 1, 2]));
        // ld2r {v4.4s, v5.4s}, [x3]
        assert_eq!(interrupted_loads(0x4d60_c864), q(&[4, 5]));
        // ld3 {v1.s, v2.s, v3.s}[1], [x0]
        assert_eq!(interrupted_loads(0x0d40_b001), q(&[1, 2, 3]));
        // ldp x29, x30, [sp, #0x100]
        assert_eq!(interrupted_loads(0xa950_7bfd), x(&[29, 30]));
        // ldp x0, x1, [x0]: x0 addresses the memory.
        assert_eq!(interrupted_loads(0xa940_0400), x(&[1]));
        // ldpsw x2, x3, [x4], #8
        assert_eq!(interrupted_loads(0x68c1_0c82), x(&[2, 3]));
    }

    #[test]
    fn not_loads_of_several_registers() {
        // stp q0, q1, [sp, #0x20]
        assert_eq!(interrupted_loads(0xad01_07e0), Loaded::default());
        // stp x29, x30, [sp, #0x70]
        assert_eq!(interrupted_loads(0xa907_7bfd), Loaded::default());
        // ld1 {v0.4s}, [x0]
        assert_eq!(interrupted_loads(0x4c40_7800), Loaded::default());
        // ld1r {v0.4s}, [x0]
        assert_eq!(interrupted_loads(0x4d40_c800), Loaded::default());
        // st1 {v0.4s-v3.4s}, [x2], #64
        assert_eq!(interrupted_loads(0x4c9f_2840), Loaded::default());
        // ldr q0, [x0]
        assert_eq!(interrupted_loads(0x3dc0_0000), Loaded::default());
        // ldr x0, [x1]
        assert_eq!(interrupted_loads(0xf940_0020), Loaded::default());
        // ldxp x0, x1, [x2]
        assert_eq!(interrupted_loads(0xc87f_0440), Loaded::default());
    }
}
