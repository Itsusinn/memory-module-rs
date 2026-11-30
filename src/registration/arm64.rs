// This file is subject to MPL-2.0. See LICENSE.

use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv8::a64::{InstDecoder, Instruction, Opcode, Operand, SizeCode};

fn decode(word: u32) -> Option<Instruction> {
    InstDecoder::default()
        .decode(&mut U8Reader::new(&word.to_le_bytes()))
        .ok()
}

pub(super) fn branch(instruction: u32, pc: usize) -> Option<usize> {
    let instruction = decode(instruction)?;
    match (instruction.opcode, instruction.operands[0]) {
        (Opcode::BL, Operand::PCOffset(offset)) => Some(pc.wrapping_add_signed(offset as isize)),
        _ => None,
    }
}

pub(super) fn address(adrp: u32, add: u32, pc: usize) -> Option<(u32, usize)> {
    let page = decode(adrp)?;
    let add = decode(add)?;
    match (page.opcode, page.operands, add.opcode, add.operands) {
        (
            Opcode::ADRP,
            [
                Operand::Register(SizeCode::X, source),
                Operand::PCOffset(offset),
                ..,
            ],
            Opcode::ADD,
            [
                Operand::RegisterOrSP(SizeCode::X, destination),
                Operand::RegisterOrSP(SizeCode::X, base),
                Operand::Immediate(displacement),
                ..,
            ],
        ) if source == base => Some((
            u32::from(destination),
            (pc & !0xfff)
                .wrapping_add_signed(offset as isize)
                .wrapping_add(displacement as usize),
        )),
        _ => None,
    }
}

pub(super) fn acquire(code: &[u32], register: u32) -> bool {
    let Some([value, zero, cas]) = code.first_chunk::<3>() else {
        return false;
    };
    let (Some(value), Some(zero), Some(cas)) = (decode(*value), decode(*zero), decode(*cas)) else {
        return false;
    };
    matches!(
        (value.opcode, value.operands, zero.opcode, zero.operands, cas.opcode, cas.operands),
        (
            Opcode::MOVZ,
            [Operand::Register(SizeCode::X, target), Operand::ImmShift(17, 0), ..],
            Opcode::MOVZ,
            [Operand::Register(SizeCode::X, expected), Operand::ImmShift(0, 0), ..],
            Opcode::CAS(2),
            [Operand::Register(SizeCode::X, comparison), Operand::Register(SizeCode::X, replacement), Operand::RegPreIndex(lock, 0, false), ..],
        ) if target == replacement && expected == comparison && u32::from(lock) == register
    )
}

pub(super) fn release(code: &[u32], pc: usize, register: u32, target: usize) -> bool {
    let Some([mov, call]) = code.first_chunk::<2>() else {
        return false;
    };
    let Some(instruction) = decode(*mov) else {
        return false;
    };
    matches!(
        (instruction.opcode, instruction.operands),
        (
            Opcode::ORR,
            [Operand::Register(SizeCode::X, 0), Operand::Register(SizeCode::X, 31), Operand::RegShift(yaxpeax_arm::armv8::a64::ShiftStyle::LSL, 0, SizeCode::X, source), ..],
        ) if u32::from(source) == register
    ) && branch(*call, pc + 4) == Some(target)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_signed_branches_and_page_relative_addresses() {
        assert_eq!(branch(0x97ff_e884, 0x327f0), Some(0x2ca00));
        assert_eq!(branch(0x9400_0001, 0x1000), Some(0x1004));
        assert_eq!(branch(0x1400_0001, 0x1000), None);
        assert_eq!(
            address(0xf000_1ac8, 0x912b_0114, 0x3272c),
            Some((20, 0x38dac0))
        );
        assert_eq!(address(0xf000_1ac8, 0x912b_0134, 0x3272c), None);
        assert_eq!(address(0x9000_0000, 0x9140_0000, 0x1000), None);
    }

    #[test]
    fn lock_registers_and_release_target_must_match() {
        let code = [0xd280_0228, 0xd280_0002, 0xc8e2_7e88];
        assert!(acquire(&code, 20));
        assert!(!acquire(&code, 21));
        assert!(!acquire(&code[..2], 20));
        assert!(release(&[0xaa14_03e0, 0x97ff_e884], 0x327ec, 20, 0x2ca00));
        assert!(!release(&[0xaa14_03e0, 0x97ff_e884], 0x327ec, 21, 0x2ca00));
        assert!(!release(&[0xaa14_03e0, 0x97ff_e884], 0x327ec, 20, 0x2ca04));
    }
}
