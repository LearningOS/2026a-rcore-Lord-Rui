//! Process management syscalls
// 与 Codex 协作，依据 rCore-Tutorial-Guide 第三、四章的接口约定处理用户地址、权限与计数。

use crate::task::{change_program_brk, current_user_token, exit_current_and_run_next, suspend_current_and_run_next};
use crate::mm::{MapPermission, PageTable, PhysPageNum, VirtAddr, PTEFlags};
use crate::timer::get_time_us;
#[repr(C)]
#[derive(Debug)]
pub struct TimeVal {
    pub sec: usize,
    pub usec: usize,
}

/// task exits and submit an exit code
pub fn sys_exit(_exit_code: i32) -> ! {
    trace!("kernel: sys_exit");
    exit_current_and_run_next();
    panic!("Unreachable in sys_exit!");
}

/// current task gives up resources for other tasks
pub fn sys_yield() -> isize {
    trace!("kernel: sys_yield");
    suspend_current_and_run_next();
    0
}

/// Translate one user byte after checking canonicality and access permissions.
fn user_byte(table: &PageTable, address: usize, access: PTEFlags) -> Option<(PhysPageNum, usize)> {
    let va = VirtAddr::from(address);
    if usize::from(va) != address {
        return None;
    }
    let entry = table.translate(va.floor())?;
    entry.flags().contains(PTEFlags::V | PTEFlags::U | access)
        .then(|| (entry.ppn(), va.page_offset()))
}

/// 将秒数和微秒数写入用户地址，支持未对齐和跨页的 TimeVal。
/// 目标范围溢出、未映射或用户不可写时返回 -1，且不修改目标内存。
pub fn sys_get_time(ts: *mut TimeVal, _tz: usize) -> isize {
    trace!("kernel: sys_get_time");
    let start = ts as usize;
    const TIME_SIZE: usize = core::mem::size_of::<TimeVal>();
    if start.checked_add(TIME_SIZE - 1).is_none() {
        return -1;
    }
    let page_table = PageTable::from_token(current_user_token());
    let mut destinations = [(PhysPageNum::from(0), 0); TIME_SIZE];

    // 先检查整个范围，避免第二页无效时已经写入第一页。
    for (i, destination) in destinations.iter_mut().enumerate() {
        let Some(byte) = user_byte(&page_table, start + i, PTEFlags::R | PTEFlags::W) else {
            return -1;
        };
        *destination = byte;
    }

    let us = get_time_us();
    let time = TimeVal {
        sec: us / 1_000_000,
        usec: us % 1_000_000,
    };
    let sec_bytes = time.sec.to_ne_bytes();
    let usec_bytes = time.usec.to_ne_bytes();
    // 按 repr(C) 的字段顺序逐字节写入，不假定相邻虚拟页的物理地址连续。
    for ((ppn, offset), byte) in destinations.iter().zip(sec_bytes.iter().chain(usec_bytes.iter())) {
        ppn.get_bytes_array()[*offset] = *byte;
    }
    0
}

/// Read or write one user byte, or query the running task's syscall count.
pub fn sys_trace(trace_request: usize, id: usize, data: usize) -> isize {
    let access = match trace_request {
        0 => PTEFlags::R,
        // Sv39 reserves the encoding W=1, R=0.
        1 => PTEFlags::R | PTEFlags::W,
        2 => return crate::task::current_syscall_count(id) as isize,
        _ => return -1,
    };
    let table = PageTable::from_token(current_user_token());
    let Some((ppn, offset)) = user_byte(&table, id, access) else {
        return -1;
    };
    let byte = &mut ppn.get_bytes_array()[offset];
    if trace_request == 0 {
        isize::from(*byte)
    } else {
        *byte = data as u8;
        0
    }
}

fn user_page_range(start: usize, len: usize) -> Option<(VirtAddr, VirtAddr)> {
    let start_va = VirtAddr::from(start);
    if !start_va.aligned() || usize::from(start_va) != start {
        return None;
    }
    if len == 0 {
        return Some((start_va, start_va));
    }
    let end = start.checked_add(len)?;
    // Every byte must lie in the same canonical Sv39 address range.
    let last = end - 1;
    if usize::from(VirtAddr::from(last)) != last || ((start as isize) < 0) != ((last as isize) < 0) {
        return None;
    }
    Some((start_va, end.into()))
}

/// Map anonymous pages in the current task's address space.
pub fn sys_mmap(start: usize, len: usize, prot: usize) -> isize {
    if !(1..=7).contains(&prot) {
        return -1;
    }
    let Some((start_va, end_va)) = user_page_range(start, len) else {
        return -1;
    };
    if len == 0 {
        return 0;
    }
    // prot uses bits 0..2 for R/W/X, MapPermission uses bits 1..3.
    let perm = MapPermission::from_bits_truncate((prot as u8) << 1) | MapPermission::U;
    if crate::task::map_current_area(start_va, end_va, perm) {
        0
    } else {
        -1
    }
}

/// Unmap the user pages covered by the byte range.
pub fn sys_munmap(start: usize, len: usize) -> isize {
    let Some((start_va, end_va)) = user_page_range(start, len) else {
        return -1;
    };
    if len == 0 || crate::task::unmap_current_area(start_va, end_va) {
        0
    } else {
        -1
    }
}
/// change data segment size
pub fn sys_sbrk(size: i32) -> isize {
    trace!("kernel: sys_sbrk");
    if let Some(old_brk) = change_program_brk(size) {
        old_brk as isize
    } else {
        -1
    }
}
