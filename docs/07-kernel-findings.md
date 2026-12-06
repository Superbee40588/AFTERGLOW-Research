# Kernel findings registry

Every classified finding from the offline PS4 14.04 kernel audit, in ID order.
Exported automatically from the approved research record on 2026-12-06 05:55.

Status legend: **SAFE/FIXED** and **SAFE/BOUNDED** mean no demonstrated
defect under the stated assumptions; **SUSPICIOUS** means a specific
concern without a demonstrated exploit; **CONFIRMED DEFECT** requires a
demonstrated unsafe data flow. Addresses are relative to the verified
14.04 kernel image.

## I017 - SAFE-FIXED

**Question:** COPYIN at 0x24e94d in 0x24e500 copies length 8 into/out of dst=[rbp-0x40]

**Evidence:** mov edx,8 ; lea rsi,[rbp-0x40] / frame 0x48 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I018 - SAFE-FIXED

**Question:** COPYIN at 0x24e989 in 0x24e500 copies length 8 into/out of dst=[rbp-0x38]

**Evidence:** mov edx,8 ; lea rsi,[rbp-0x38] / frame 0x48 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I019 - INCOMPLETE

**Question:** COPYIN at 0x6f2297 in 0x6f2010 copies length 4 into/out of dst=r14

**Evidence:** mov edx,4 ; r14 = cmove([rbp-0xe8], rbx) at 0x6f20f6 / frame 0x128 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** INCOMPLETE

**Unresolved:** r14 is a cmove of a stack slot or rbx; the rbx path's capacity is not established

## I020 - SAFE-FIXED

**Question:** COPYIN at 0x6fc439 in 0x6fc160 copies length 0x38 into/out of dst=[rbp-0x2c0]

**Evidence:** mov edx,0x38 ; lea r15,[rbp-0x2c0] at 0x6fc401 / frame 0x2e8 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I021 - SAFE-FIXED

**Question:** COPYIN at 0x709e96 in 0x709d20 copies length 4 into/out of dst=[rbp-0x21c]

**Evidence:** mov edx,4 ; lea rbx,[rbp-0x21c] / frame 0x298 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I022 - SAFE-FIXED

**Question:** COPYOUT at 0x6f2b03 in 0x6f2010 copies length 4 into/out of src=[rbp-0x90]

**Evidence:** mov edx,4 ; lea rdi,[rbp-0x90] / frame 0x128 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I023 - SAFE-FIXED

**Question:** COPYOUT at 0x6f2c39 in 0x6f2010 copies length 4 into/out of src=[rbp-0x90]

**Evidence:** mov edx,4 ; lea rdi,[rbp-0x90] / frame 0x128 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I024 - SAFE-FIXED

**Question:** COPYOUT at 0x70a5c9 in 0x709d20 copies length 0x18 into/out of src=[rbp-0x1b0]

**Evidence:** mov edx,0x18 ; lea rdi,[rbp-0x1b0] / frame 0x298 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I025 - SAFE-FIXED

**Question:** COPYOUT at 0x70a8cf in 0x709d20 copies length 0x18 into/out of src=[rbp-0x180]

**Evidence:** mov edx,0x18 ; r14=[rbp-0x180] at 0x70a886 / frame 0x298 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I026 - SAFE-FIXED

**Question:** COPYOUT at 0x70a8ff in 0x709d20 copies length 0x150 into/out of src=[rbp-0x180]

**Evidence:** mov edx,0x150 ; lea rdi,[rbp-0x180] (ends exactly at the canary slot rbp-0x30) / frame 0x298 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I027 - SAFE-FIXED

**Question:** COPYOUT at 0x70ac59 in 0x709d20 copies length 4 into/out of src=[rbp-0x21c]

**Evidence:** mov edx,4 ; lea rdi,[rbp-0x21c] / frame 0x298 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I028 - SAFE-FIXED

**Question:** COPYOUT at 0x70b89c in 0x70b660 copies length 0x18 into/out of src=[rbp-0x70] dst=[rbp-0x88]

**Evidence:** mov edx,0x18 ; rdi=r13=[rbp-0x70] ; rsi=r14=[rbp-0x88] / frame 0x98 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I029 - SAFE-FIXED

**Question:** COPYOUT at 0x70b8f1 in 0x70b660 copies length 8 into/out of src=[rbp-0x50]

**Evidence:** mov edx,8 ; lea rdi,[rbp-0x50] / frame 0x68 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - len is an immediate constant

## I030 - INCOMPLETE

**Question:** COPYOUT at 0x70ba19 in 0x70b9b0 copies length 0x18 into/out of src=r8

**Evidence:** mov edx,0x18 ; rbx=r8 at 0x70b9df ; rdi=r15=[rbp+0x18] / frame 0x28 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** INCOMPLETE

**Unresolved:** r8 is caller-supplied; its buffer capacity is not established from this function alone

## I031 - SAFE-BOUNDED

**Question:** I019 resolved: capacity of the rbx destination path at COPYIN 0x6f2297

**Evidence:** fn 0x6f2010: r14=[rbp-0xe8] at 0x6f20e8; rbx=[r15+0x18] at 0x6f20ef; test rbx,rbx; cmove r14,rbx at 0x6f20f6 / r15=rdx=[rbp-0x90] user struct (caller 0x70735f) / frame 0x128 / len 4

**Validation:** SAFE/BOUNDED - rbx path only when rbx==0 (NULL dest, copyin fault -> EFAULT); else [rbp-0xe8] fits

**Unresolved:** whether the 14.04 copyin fault fixup covers the destination store (standard FreeBSD behaviour, not re-derived)

## I032 - SAFE-FIXED

**Question:** I030 resolved: origin and capacity of the r8/r13 arguments at COPYOUT 0x70ba19

**Evidence:** caller chain: 0x70ba19 in 0x70b9b0 <- call 0x70b059 in 0x70aec0 <- call 0x70a55b in 0x709d20; at 0x70a53b lea rax,[rbp-0x210]; push rax at 0x70a548 -> callee [rbp+0x28] -> r13 at 0x70aedf -> pushed as callee stack arg -> [rbp+0x18] -> r15 copyout source / r8=r12 is the user destination / frame 0x298 / len 0x18

**Validation:** SAFE/FIXED - source is [rbp-0x210] in the 0x298 frame (0x18 bytes ends at rbp-0x1f8); user destination is validated by copyout

## I033 - COMPLETE-NO-NEW-SITES

**Question:** Depth-3 expansion may reveal more copy sites

**Evidence:** Depth-2 inventory had 14 sites

**Validation:** 176 functions walked (was 119) and still exactly 14 unique copy sites

**Unresolved:** New sites appear only if the graph or boundaries change

## I034 - SAFE

**Question:** Deref 0x70ad09 [rax+0xb40] may read user-influenced data

**Evidence:** rax=[rbp-0x1c8]; the struct at rbp-0x1d0 is passed by address to kernel calls at 0x709dc2/0x709e14/0x70a153/0x70a265/0x70a355/0x70a727/0x70acbf and its only direct store is mov byte [rbp-0x1d0] ; 0

**Validation:** SAFE - no user pointer reaches the struct; the compare is against a memory-size constant

**Unresolved:** Exact object type is unsymbolized

## I035 - SAFE

**Question:** Deref 0x70b18f [rax+0x28] may use unvalidated lookup output

**Evidence:** rax=[rbp-0x48] is written by lookup 0x6f65f0 called at 0x70b166 with id=[r15+0xc] and type 0x8002; eax is tested and the error path branches at 0x70b173 before the deref; [rax+0x28] is passed to mtx_lock 0x72b840

**Validation:** SAFE - kernel-owned object; user controls only the id

**Unresolved:** Whether the lookup can return success with a NULL out pointer (would be a kernel NULL deref panic)

## I036 - SAFE

**Question:** User qwords [rbp-0x278] and [rbp-0x290] passed to 0x70aec0 may be dereferenced as kernel pointers

**Evidence:** At 0x70a55b rdx=[rbp-0x278] and rcx=[rbp-0x290]; inside 0x70aec0 they are rbx=rdx (0x70aee6) and r14=rcx (0x70aedc)

**Validation:** SAFE - no [rbx]/[r14] memory operand exists in the function; both flow only into copy-helper arguments and into the user destination of the 0x70ba19 copyout

**Unresolved:** Semantics of helper 0x6f72d0 (called with edx=0x3ffffff) not established

## I037 - SAFE-FIXED

**Question:** Helper 0x6f8d30 (notifyEvent) dereferences its pointer argument as a kernel list link; check whether that argument can be the user-derived qword from 0x70aec0

**Evidence:** fn 0x6f8d30: lookup 0x6f65f0(id,0x8001,&[rbp-0x38]); mtx_lock(obj+0xa0); call 0x6f8ac0(obj+0xa0,rsi,0) which writes [rsi]=0 and [rsi+8]=obj->tail then links rsi into obj->list; mtx_unlock; releaseKid; panic 'notifyEvent()->releaseKid(0x%08x)' / in 0x70aec0 [rbp-0x68]=entry rsi is written once and reloaded at every 0x6f8d30/0x6f83f0 site / only caller of 0x70aec0 is 0x70a55b which passes rsi=rbx=[rbp-0x218]; [rbp-0x218] is filled by waitEvent 0x6f8440 or pollEvent 0x6f8bd0 from the softc queue [obj+0xd0] / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - the pointer is used directly as a kernel list link (not copyin/copyout) but its provenance is the driver event queue, not user data

**Unresolved:** any path where entry rsi of 0x70aec0 is user-controlled or [rbp-0x68] is rewritten; the [rsi] writes would then be a kernel write primitive

## I038 - SAFE-FIXED

**Question:** Helper 0x6f83f0 frees or dereferences its pointer argument; check whether it can be a user-derived pointer

**Evidence:** fn 0x6f83f0: rsi=rdi; rdi=[0x277d630] (uma zone); edx=0; tail jmp 0x211880 / 0x211880 is uma_zfree in uma_core.c (source string 0x7b62e8) / at 0x70af33/0x70af68/0x70afd6/0x70b559 rdi=[rbp-0x68] = kernel event object / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - uma_zfree of the event object; never a copyin/copyout argument and not user data

**Unresolved:** a user-controlled pointer reaching uma_zfree (kernel free primitive)

## I039 - SAFE-FIXED

**Question:** Op handler 0x6f2010 may dereference qwords taken from the user struct (rdx at entry) as kernel pointers

**Evidence:** r15=rdx=[rbp-0x90] is a kernel stack copy (caller 0x706560 copyin at 0x70733c) / [r15+0x18]->rbx/r14->copyin source at 0x6f2297 (len 4 into [rbp-0xe8]); [r14] is read only after a successful copyin / [r15+8]->[rbp-0xa0]->32-bit scalar in the 0x6edce0 coredump record (error path) / [r15] and [r15+0x10] are only null-checked / copied dword [r14]->timestamp arithmetic->scalars / no memory operand uses these locals as base / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - no direct dereference; the only pointer use is the copyin source

**Unresolved:** a memory operand using a received qword as base register

## I040 - SAFE-FIXED

**Question:** Op handler 0x6fc160 may dereference qwords from the copied struct as kernel pointers

**Evidence:** caller 0x706560 copyin at 0x7073a7 -> rsi=&[rbp-0x90]; rdx=&[rbp-0xac] / [r15+0x10]->copyin source at 0x6fc439 (0x38 bytes into [rbp-0x2c0]) / [r15]->pushed as a 32-bit scalar into the 0x6edce0 coredump record / copied fields: [rbp-0x2c0]<=0x38 (size compare); [rbp-0x2b8]<=0x2000 stored at obj+0x80; [rbp-0x2b0]<=0x100000 stored at obj+0x88 and obj+0x40; dwords -> flag bits / no memory operand uses these locals as base / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - bounded compares and scalar stores; no direct dereference

**Unresolved:** a copied qword used as a base register

## I041 - SAFE-FIXED

**Question:** User qword [rbp-0x278] reaches 0x70b9b0 as arg1 (rdi) on the case-0 short-read path and may be dereferenced

**Evidence:** CFG walk (cfg_reach.py) shows 0x70b037/0x70b059 reachable from the jbe at 0x70afa1 (case 0) / rbx=rdx at 0x70aee6 and is not rewritten in the 0x70af8e block / 0x70b9b0 saves rdi at [rbp-0x40]; later rdi=[rbp-0x40] -> 0x70c890 (r8d=1) -> 0x70c720 which checks [rsi+0x10] >= len+done and calls copyout 0x2bdbc0 with rsi=user+done / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - copyout validates the user destination; no direct dereference

**Unresolved:** a direct [rdi] access before the copyout or a missing copyout validation

## I042 - SAFE-FIXED

**Question:** Correction to I036: the user qwords [rbp-0x278]/[rbp-0x290] from 0x70aec0 do not flow to 0x6f8d30 or 0x6f83f0

**Evidence:** 0x70aec0 [rbp-0x68] = entry rsi (single write at 0x70aeff) and is reloaded at every notify/free site; entry rsi at the only caller 0x70a55b is rbx=[rbp-0x218], an event from waitEvent 0x6f8440 / pollEvent 0x6f8bd0 / [rbp-0x278] (entry rdx) is only used at 0x70b037 as arg1 of 0x70b9b0 (see I041); [rbp-0x290] (entry rcx) is a length / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** CORRECTED - no user qword reaches 0x6f8d30/0x6f83f0; the notify/free argument is the kernel event object

**Unresolved:** a user qword reaching notifyEvent/uma_zfree

## I043 - SAFE-FIXED

**Question:** Remaining 0x6f8d30 callers may pass a user-derived pointer into notifyEvent

**Evidence:** all 14 direct call sites traced backward (audit_helpers.py): 0x6f51a0/0x6f8fe0/0x70da40 pass allocEvent 0x6f8410 (uma_zalloc zone 0x277d630); 0x703fe0 passes popEvent 0x6f8ee0 or allocEvent; 0x6faf40/0x705780 pass 0x6f65f0 lookup objects; 0x709d20 passes [rbp-0x218]/[rbp-0x268] events; 0x70aec0 passes [rbp-0x68] (I037); 0x70b9b0 passes the entry event; 0x93fb20 is a data false positive (bytes e8 0b 92 db ff; no prologue within 0x1c7000 and no instruction alignment decodes a call there) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - 13/13 real call sites kernel-owned; 1 data false positive

**Unresolved:** a caller passing a user qword

## I044 - SAFE-FIXED

**Question:** Remaining 0x6f83f0 callers may pass a user-derived pointer into uma_zfree

**Evidence:** all 27 direct call sites traced backward: 0x6f2010 [rbp-0x118] = allocEvent; 0x6f51a0 allocEvent; 0x6faf40 [rbp-0x148] = 0x6f65f0 lookup; 0x6fd780 popEvent 0x6f8ee0 / allocEvent; 0x702330 popEvent / allocEvent [rbp-0x198]; 0x703fe0 popEvent / allocEvent; 0x705780 [obj+0x28] child of lookup; 0x709d20 event [rbp-0x218]/[rbp-0x268]; 0x70aec0 [rbp-0x68] (I038); 0x70b660 event [rbp-0x60]; 0x70b9b0 event [rbp-0x38]; 0x70da40 allocEvent / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - 27/27 call sites kernel-owned

**Unresolved:** a caller passing a user qword

## I045 - SAFE-BOUNDED

**Question:** Kids of type 0x8001 (SceIpmiMgrSvSx, zone 0x277d600) store user qwords at obj+0x80/+0x88 which may be dereferenced as kernel pointers

**Evidence:** createKid 0x6f5f00(type 0x8001, zone 0x277d600) -> constructor 0x6fc0c0; writes 0x6fc6b0 ([rax+0x80]=[rbp-0x2b8]) and 0x6fc6be ([rax+0x88]=[rbp-0x2b0]) from the copied 0x38-byte struct; source fields bounded at 0x6fc4a2 (struct[8] <= 0x2000) and 0x6fc4bc (struct[0x10] <= 0x100000); only consumers found in the 0x8001-kid functions: 0x70a415/0x70a428 in 0x709d20 (mov rax,[rdi+0x88] / [rdi+0x80]; add rax,0x100; cmp rax,[rbp-0x290] user length; ja error); no memory operand uses them as base / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - scalar arithmetic and compare only; bounded at the write sites

**Unresolved:** a memory operand using obj+0x80/+0x88 as base or as an unbounded length

## I046 - SAFE-FIXED

**Question:** obj+0x90/obj+0x98 (unbounded user qwords struct[0x28]/struct[0x30]) may be dereferenced as kernel pointers

**Evidence:** writes 0x6fc70f ([rax+0x90]=[rbp-0x298]) and 0x6fc71d ([rax+0x98]=[rbp-0x290]) with no bound; consumers: 0x70908e mov rax,[rdi+0x90] -> [rbp-0xa0] -> copyout 8 at 0x7090e2; 0x70a3e6 mov r15,[rax+0x98] -> push r15 at 0x70a559 -> 0x70aec0 [rbp+0x10] -> 0x70b03b -> 0x70b9b0 mov [r15+0x10],r14 at 0x70b9f6 -> copyout 0x18 at 0x70ba19; no base-register use in the scans / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - only scalar copyout sources; no memory operand uses them as base

**Unresolved:** a consumer that uses either value as a pointer or offset

## I047 - SAFE-BOUNDED

**Question:** obj+0x48 receives struct[0] (<=0x38) and may be dereferenced as a kernel pointer

**Evidence:** write 0x6fc6a5 ([rax+0x48]=[rdx], rdx=[rbp-0x2d8]); struct[0] checked <= 0x38 at 0x6fc48b; no reader of [kid+0x48] found by the slot-taint scan over every function that obtains a 0x8001 kid (0x6f40d0/0x6f51a0/0x6f8440/0x6f8d30/0x6fd780/0x700010/0x7035f0/0x703fe0/0x706560/0x709d20/0x6fc160) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - the value cannot be a kernel address (<= 0x38); no consumer located

**Unresolved:** a reader that adds it to a kernel base or dereferences it

## I048 - INCOMPLETE

**Question:** The object at [rbx+0x68] in 0x6fc160 receives struct[0x10] (<=0x100000) at +0x40 and may be dereferenced

**Evidence:** write 0x6fc8bf ([rcx+0x40]=[rbp-0x2b0], rcx=[rbx+0x68]); struct[0x10] bounded <= 0x100000 at 0x6fc4bc; rbx is an element of the list at [0x1afdf68+0x38] (name buffer at rbx+0x28, id at +0x48, mutex-like at +0x68) - object type not established; no reader of +0x40 on this object found / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** INCOMPLETE - object type and consumers not established; the stored value is bounded <= 0x100000 so it cannot itself be a kernel pointer

**Unresolved:** a consumer that uses [obj+0x40] as a pointer or an unbounded offset

## I049 - SAFE-BOUNDED

**Question:** I048 resolved: the object at [rbx+0x68] in 0x6fc160 is a SceIpmiMgrConnectionCB and its +0x40 field is never dereferenced as a kernel pointer

**Evidence:** ConSx zone 0x1afdf70 (created 0x70bf6e, string 0xb280cd SceIpmiMgrConnectionCB); allocated and sx_init(+0, SceIpmiMgrConSx) at 0x6fceb5-0x6fcee6 in 0x6fcb20; stored at 0x6fd05f [0x8004kid+0x28]=ConSx; 0x6f3311 [ConnectRequest+0x68]=[0x8004kid+0x28]; writes of +0x40: 0x6fcf0b (=0), 0x6f36af (=[0x8001kid+0x88], the bounded size counter from I045), 0x6fc8bf (=copied struct[0x10], checked <=0x100000 at 0x6fc4bc); region-wide taint scans 0x6ed000-0x72e800 seeded from [X+0x28] and [X+0x68] find no read of ConSx+0x40; ConSx is passed to 0x6fdfc0 and 0x6fe0b0, neither touches +0x40 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - both writes carry values bounded <=0x100000 and no consumer uses it as a pointer; residual: consumers outside ipmimgr were not enumerated

**Unresolved:** a memory operand using ConSx+0x40 as base or as an unbounded offset

## I050 - SAFE-FIXED

**Question:** I031 resolved: a fault on the copyin DESTINATION store returns EFAULT instead of panicking

**Evidence:** copyin 0x2bdcb0 is inline: after the stack-overlap check it sets curpcb(gs:[0x20])+0xd0 = [0x111f9a0] = 0xffffffffca945d50 (0x2bdd50) at 0x2bdcd6-0x2bdce6, then rep movsq (0x2bdd23) + rep movsb (0x2bdd2b); fixup 0x2bdd50 clears [pcb+0xd0] and returns rax=0xe (EFAULT) / trap side: page-fault handler 0x14a640 compares tf_rip ([r14+0xa8]) against a small PC table (0x111f878..0x111f8b0, 8 known PCs at 0x1c2810/0x1c2820/0x1c0/0x1c20e0/0x1c3b01/0x1c3b26/0x1c3b3e/0x1c3b16 with fixups 0x1c3cd0/0x1c3cf0/0x1c3d10/0x1c3d40) and then at 0x14acc3 checks pcb_onfault: if non-zero it stores onfault into tf_rip (0x14ace6), else it calls the fatal path 0x14ad10 / no extable section exists (no extable strings) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE - the fixup is keyed on the pcb_onfault pointer, not on a PC range, so the faulting access (source or destination) is irrelevant; the PC table does not contain any copyin PC

**Unresolved:** a trap path that bypasses the 0x14acc3 pcb_onfault check for faults inside rep movs

## I051 - SAFE-FIXED

**Question:** I035 resolved: lookup 0x6f65f0 cannot return success with a NULL out pointer when the caller passes a valid out pointer

**Evidence:** fn 0x6f65f0: r14=rdx (out), rbx=lookup result; r15d=2 default; success path only at 0x6f6682 (xor r15d,r15d) reached when rax!=0 and (r12d==0x7ffffff or r12d==[rbx+0x10]); then 0x6f6685 test r14,r14 / je return / 0x6f668a mov [r14],rbx (rbx=rax non-NULL) / every error path keeps r15d=2 (rax==0 at 0x6f6652, [rax+4]==1 at 0x6f665b, id mismatch at 0x6f6675) / all 90 call sites pass a non-NULL out: 86 via lea rdx,[rbp-X] and 4 via registers holding lea [rbp-X] (0x6f0051 rbx=[rbp-0x50], 0x700e13 r14=[rbp-0x160], 0x711669 r15=[rbp-0x50], 0x711b0f rbx=[rbp-0x40]) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE - success implies a non-NULL object in *out; the only unwritten-success path requires the caller to pass out==NULL, which no caller does

**Unresolved:** a caller passing a NULL out pointer and then dereferencing it on success

## I052 - SAFE-BOUNDED

**Question:** The 8-entry PC table at 0x111f878 used by 0x14a640 is a controlled fault-recovery table for the return-to-user (doreti) path

**Evidence:** table qwords in order: 0x1c2810, 0x1c2820, 0x1c0, 0x1c20e0, 0x1c3b01, 0x1c3b26, 0x1c3b3e, 0x1c3b16 / first four compare to 0x14abcd (epilogue; tf_rip unchanged) / 0x1c3b01 (mov fs,eax) -> tf_rip=0x1c3cd0: tf_trapno(=[rsp+0x78])=9, call 0x14a640, tf_fs(=[rsp+0x7c])=0x13, jmp 0x1c3aa0 / 0x1c3b26 (mov gs,esi) -> 0x1c3cf0: popfq, trapno=9, call trap, tf_gs(=[rsp+0x7e])=0x1b, jmp doreti / 0x1c3b3e (wrmsr MSR_KERNEL_GS_BASE) -> 0x1c3d40: trapno=9, call trap, [curthread+0x388]+0x48=0, jmp doreti / 0x1c3b16 (wrmsr MSR_FS_BASE) -> 0x1c3d10: trapno=9, call trap, [curthread+0x388]+0x40=0, jmp doreti / context 0x1c3acb-0x1c3b47 restores fs/gs/es/ds and MSR bases from curpcb([gs:0x20])+0x40/0x48 / preceded at 0x14a961 by call 0x16f650 (DR6/DR7 debug filter, kernel-address test) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - the four cleanup fixups set trapno 9, deliver the signal through trap(), sanitize the selector or pcb base and re-enter doreti; the four plain-return entries leave tf_rip unchanged and the caller re-enters doreti at 0x1c3aa0 (no memory-safety consequence demonstrated)

**Unresolved:** an entry that resumes user code with an unsanitized fs/gs base or skips the signal delivery

## I053 - SAFE-BOUNDED

**Question:** createKid 0x6f5f00 per-type quota counters ([proc+0x410]/[0x414]/[0x418] checked against 0x3f/0x7f/0xbf) have an off-by-one, a signed bypass, or a double increment

**Evidence:** type 0x8001: 0x6f60c2 mov ecx,[rax+0x410]; 0x6f60c8 cmp ecx,0x3f; 0x6f60cb ja error; 0x6f60d1 inc ecx; 0x6f60d3 mov [rax+0x410],ecx / type 0x8004: 0x6f615c..0x6f6169 cmp 0x7f / inc / store / type 0x8002: 0x6f6136..0x6f6146 cmp 0xbf / inc / store / rax=[curthread+8] at 0x6f60b8/0x6f6132/0x6f6158 / all three compares are unsigned ja / the [proc+0xf8] lock is only taken afterwards at 0x6f618c (call 0x3792c0) / ids come from the separate registry 0x24e500: id masked to 13 bits at 0x24eb12 (and 0x1fff), stored at [obj+0x224] / releaseKid 0x6f66b0 has no decrement of 0x410/0x414/0x418 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - ja is unsigned (a negative int32 fails the check), each path increments exactly once and stores at most 0x40/0x80/0xc0; the counters are quotas, not id indexes (id space is 13-bit in 0x24e500); the read-modify-write is not atomic and the object lock is taken after it, so concurrent callers can undercount the quota - no memory-safety effect demonstrated

**Unresolved:** a consumer that indexes a 0x40/0x80/0xc0 array by these counters, or a counter wrap

## I054 - SAFE-BOUNDED

**Question:** The id registry 0x24e500 capacity arithmetic ([obj+0x220] << 7 vs [obj+0x224]/[obj+0x228], 13-bit id mask) can overflow or wrap and produce an out-of-range block index

**Evidence:** init 0x24e100 (called from 0x24f530 with edi=0x1000 at 0x24f536): [rbx+0x220]=1, [rbx+0x228]=edi, [rbx+0x22c]=0; block = malloc(0x1800) = 0x80 slots * 0x30 / capacity expression at 0x24e552-0x24e55a: eax=[0x220]; shl eax,7; ecx=eax-1; cmp r13d([0x224]),ecx; jle have-capacity / growth 0x24e580-0x24e58a: eax+=0x80; cmp eax,[0x228]; jg fail / block store 0x24e9e4: [r14 + rax*8] = r13 with rax = old [0x220] <= 0x1f / index 0x24e67f: [r14 + (id>>7)*8], slot (id&0x7f)*0x30, entry state at +0x26 / release mask 0x24eb12: and r15d,0x1fff / packed 16-bit id at 0x24e4ad: ([entry+0x28]<<13)/index / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - max capacity is 0x1000 entries (0x20 blocks of 0x80), so the block index is <= 0x1f inside the 0x20-entry pointer array at obj+0, and ids <= 0xfff are within the 13-bit mask (no wrap); compares are signed but all values are small positive; the shift cannot overflow (blocks <= 0x20)

**Unresolved:** a capacity above 0x2000 (mask wrap) or an id used to index before the capacity check

## I055 - SAFE-BOUNDED

**Question:** The id lookup 0x24f1b0 can return a stale or freed slot (or an un-referenced [entry+0x10] pointer) because state/generation are not validated or the object is not refcounted under the lock

**Evidence:** 0x24f1b0: id must be <= 0xffff (0x24f1c1); index = id & 0x1fff (0x24f1f1); under registry lock (0x24f1fb) index < ([0x220]<<7) (0x24f200-0x24f20e); generation check (gen=[entry+0x28]; (gen<<13)/index == id) at 0x24f28e-0x24f29e; state [entry+0x26]==3 at 0x24f2a4; type [entry+0x20] at 0x24f2b4; owner [entry+0x18]=curthread at 0x24f2d3; entry sx (=[entry+0]) locked at 0x24f2f5; owner re-checked at 0x24f322; [entry+0x10] checked non-zero and read at 0x24f3bc-0x24f3d0 while the entry lock is held / caller 0x6f65f0: NULL check 0x6f664f; inc [obj] refcount at 0x6f6677; then 0x24eb70 verifies owner and sx_xunlock at 0x6f667d / releaseKid 0x6f66b0: lookup, dec [obj], and only at 0 does it call 0x24eae0 + free 0x6f6420 (0x6f6711-0x6f6738), then drops the entry lock at 0x6f6742 / 0x24eae0 bumps generation (inc word [entry+0x28] at 0x24eb4b under registry lock) and clears [entry+0x10] at 0x24eb55 after unlocking the registry but under the caller's entry lock / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - generation, state, type and owner are validated under the registry lock, and release zeroes the slot only while the entry lock is held, so the lookup read and the release are serialized; the object refcount is incremented before the entry lock is dropped. Residual: the packed generation is only 3 bits (shl 0xd + movzx ax), so it wraps every 8 recycles of a slot (ABA), and a release caller that does not hold the entry lock was not excluded

**Unresolved:** a lookup returning [entry+0x10] after the slot was released, or a caller using the object after the refcount drops to 0

## I056 - SAFE-BOUNDED

**Question:** The kid destroy path (releaseKid 0x6f66b0 -> 0x6f6420 -> type destructor -> 0x6f5e70) can double-free the kid or free it while another thread still holds a reference

**Evidence:** kid refcount [kid] is a dword initialized to 1 at createKid 0x6f5fa6, incremented at 0x6f6677 on a successful 0x6f65f0 lookup, decremented at 0x6f6711 under the entry lock (held from 0x24f2f5 to 0x24eb70 at 0x6f6742) / destroy only when the decrement reaches 0 and [kid+4]==1: 0x24eae0 releases the id (bumps generation, clears [entry+0x10] at 0x24eb55), 0x6f6420 decrements the per-process quotas, then the type switch 0x6f6752 calls a type destructor (0x70b4f0/0x709940/0x707d20/0x70b570) and 0x6f5e70 frees the name buffer and the kid via uma_zfree / 0x6f6420 is a process-quota cleanup: hash 0x1b28550 keyed by pid [proc+0xb0], counters at proc+0x410/414/418 decremented under [proc+0xf8] with a panic on underflow (0x6f6570 test r15d,r15d / je 0x6f659c) / a second release of the same id finds no entry (lookup state/generation check) and panics at 0x6f67cb/0x6f67f4 instead of freeing / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - refcount inc/dec are serialized by the entry lock, the id is released before the free, and a duplicate release panics rather than freeing twice; residual: the createKid quota increment (I053) is not under the [proc+0xf8] lock, so a lost update can make the destroy path hit the underflow panic (DoS, not memory corruption); release-id callers outside ipmimgr were not audited

**Unresolved:** a path that frees the kid while [kid] > 0, or two paths that free it

## I057 - SAFE-FIXED

**Question:** The type-0x8001 destructor 0x7034f0 can double-free a sub-object (EQSx queue element or channel) that another path also frees

**Evidence:** 0x7034f0: 0x6f8210(kid+0xa0) drains the EQSx queues - TAILQ +0x20 elements via 0x140600 (VM release) and TAILQ +0x30 elements via uma_zfree(zone 0x277d630) under the EQSx sx at +0xa0, then sx_destroy(+0xa0) / then locks kid+0x28, reads [kid+0x78] channel id, sets it to -1, unlocks, and if != -1 calls 0x70ccf0(id,[kid+0x10]) / then sx_destroy(kid+0x28) / the EQSx queues are only modified under the same sx (waitEvent 0x6f8440 / pollEvent 0x6f8bd0 remove under lock), so a removed event is no longer in the TAILQ / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - removal and drain are serialized by the EQSx sx; the channel id is cleared under kid+0x28 sx before release

**Unresolved:** a path that frees a queue element without removing it under the EQSx lock

## I058 - SAFE-BOUNDED

**Question:** The ConnectionCB (zone 0x1afdf70) stored at [kid+0x28] can be freed twice - the type-0x8002 destructor 0x6ffd20 and the type-0x8004 destructor 0x703570 both free it

**Evidence:** 0x6ffd20: rbx=[rdi+0x28]; test rbx,rbx; je epilogue; sx_xlock(rbx); ...; sx_destroy; uma_zfree(0x1afdf70,rbx) / 0x703570: rbx=[rdi+0x28]; [rdi+0x28]=0; sx_xlock(rbx) with NO NULL check; if !(flags&2): sx_destroy; uma_zfree(0x1afdf70,rbx) / each kid has exactly one type, so only one destructor runs per kid / the only store of a ConSx into a kid is 0x6fd05f ([0x8004kid+0x28]=rbx); the 0x8002 ctor 0x6f2000 sets [kid+0x28]=0 and no other store to a 0x8002 kid was found in ipmimgr / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - single-owner evidence (one store site) and the 0x8002 path is NULL-checked; residual: 0x703570 would panic on sx_xlock(0) if a 0x8004 kid ever reached destroy with +0x28==0 (no such path found), and the 0x8002 free path has no located source for its pointer

**Unresolved:** the same ConSx pointer reachable from two kids, or [0x8004kid+0x28]==0 at destroy

## I059 - SAFE-FIXED

**Question:** The type-0x8008 destructor 0x70c940 double-frees the channel queue elements drained from +0x48/+0x58 or the buffer list at +0x90

**Evidence:** 0x70c940: sx_xlock(kid+0x28); drains TAILQ +0x48 (unlink, and byte [elm+0x10],0xfe, dec [kid+0x68], call 0x140600) and TAILQ +0x58 (same with [kid+0x6c]); sx_xunlock; drop thread ref; 0x70c1e0(kid+0x90) which walks a list and uma_zfree(zone 0x277d648, element) per element; sx_destroy(kid+0x28) / no uma_zfree of the kid itself in this destructor / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - every element is unlinked from its TAILQ before 0x140600/uma_zfree, under the channel sx at kid+0x28

**Unresolved:** an element freed without unlinking, or the same list drained twice

## I060 - SAFE-FIXED

**Question:** beginSendChannel 0x70cdc0 can race or double-free the channel +0x48/+0x58 queue elements

**Evidence:** 0x70cdc0: sx_xlock(kid+0x28) at 0x70ce37; error path sx_xunlock at 0x70ce60; success path calls 0x70cff0 at 0x70cf0d with the sx held; sx_xunlock at 0x70cf42 after the call / it validates [kid+0x70]!=-1 and [kid+0x68]==0 and [kid+0x88] against the length / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - lock held across the call to the queue core, released after

**Unresolved:** a call into 0x70cff0 without the sx held

## I061 - SAFE-FIXED

**Question:** endReceiveChannel 0x70df10 can race with the queue drain on the +0x88 size counter

**Evidence:** 0x70df10: sx_xlock(kid+0x28) at 0x70df6d; sub qword ptr [kid+0x88], r13 at 0x70df72; call 0x70d720 at 0x70df7c; sx_xunlock at 0x70df8c / panic string 0xb283c5 pChannelObject->channelCB.curProcTid != curthread->td_tid confirms the channel object / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - the bounded size counter is decremented under the same sx the destructor takes

**Unresolved:** an update of +0x88 without the sx

## I062 - SAFE-BOUNDED

**Question:** The 0x70cff0 request core leaves a stack waiter descriptor linked in the +0x48/+0x58 TAILQ after returning (dangling element later drained by 0x70c940)

**Evidence:** enqueue 0x70d1fd-0x70d20c: TAILQ_INSERT_TAIL of &[rbp-0x80] into [kid+0x48] or [kid+0x58] (selected by r15b bit0 at 0x70d178/0x70d199), inc [kid+0x68/0x6c] (0x70d20c) / the descriptor is a waiter record filled at 0x70d1e1-0x70d1f5 and slept on via 0x140110 (kern_synch.c) / unlink 0x70d4e8-0x70d4f6, and byte [rbp-0x70],0xfe at 0x70d500, dec [kid+0x68/0x6c] at 0x70d504 / destructor 0x70c940 unlinks, clears the same bit and calls 0x140600 (kern_synch wakeup/release, no heap free) under kid+0x28 sx / bit0 clear is observed only after the unlink (unlink precedes clear in both removers) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - no heap free of the stack descriptor; unlink/clear ordering is consistent in both removers and all queue ops are under kid+0x28 sx; the exact bit0 guard on every unlink path was not proven instruction by instruction

**Unresolved:** a return with bit0 still set and the element linked, followed by a drain

## I063 - SAFE-FIXED

**Question:** cancelSendChannel 0x70d5f0 can race with the queue drain on the +0x88 size counter

**Evidence:** 0x70d5f0: sx_xlock(kid+0x28) at 0x70d64d; sub qword ptr [kid+0x88], r13 at 0x70d652; sx_xunlock at 0x70d66c / panic string 0xb28407 cancelSendChannel()->releaseKid confirms the path / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - the same sx guards the counter and the queue drain

**Unresolved:** an update of +0x88 without the sx

## I064 - SAFE-FIXED

**Question:** tryBeginSendChannel 0x70e040 can call the queue core without the sx

**Evidence:** 0x70e040: sx_xlock(kid+0x28) at 0x70e0c1; error path sx_xunlock at 0x70e0ef; success path 0x70e15e calls 0x70cff0 at 0x70e180 with the sx held / panic string 0xb2851e tryBeginSendChannel()->releaseKid confirms the path / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - lock held across the call

**Unresolved:** a call into 0x70cff0 without the sx held

## I065 - INCOMPLETE

**Question:** The 0x8002 kid +0x28 is only ever zero-initialised, so the 0x6ffd20 destructor would destroy/free a NULL slot

**Evidence:** ctor 0x6f2000 sets [kid+0x28]=0 at 0x6f2004 / writer found: 0x6f4e45 in fn 0x6f40d0 (real function start 0x6f40d0, verified by walking from the prologue) - rax=[rbp-0x2d8] where [rbp-0x2d8] is the out slot of createKid(0x8002) at 0x6f480c (edi=0x8002 at 0x6f4807, rcx=&[rbp-0x2d8] at 0x6f4800), and [rax+0x28]=rbx / rbx at that point = [[X+0x60]+0x28]: 0x6f4d57 mov rbx,[rax+0x60]; 0x6f4d9f mov rbx,[rbx+0x28] / destructor 0x6ffd20: mov rbx,[rdi+0x28]; test rbx,rbx; je epilogue; sx_xlock/sx_destroy/uma_zfree(zone 0x1afdf70,rbx) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** INCOMPLETE - +0x28 is not only zero-initialised (written at 0x6f4e45), but the provenance of [[X+0x60]+0x28] was not resolved to the ConnectionCB zone; whether the 0x6ffd20 free is of a valid ConSx is therefore not established

**Unresolved:** the stored value is not a zone-0x1afdf70 allocation (wrong-zone free) or the destructor runs with +0x28==0

## I066 - SAFE-BOUNDED

**Question:** A 0x8004 kid can reach the destructor 0x703570 with +0x28 == 0, so sx_xlock(0) faults because there is no NULL check

**Evidence:** ctor 0x6fc150 sets [kid+0x28]=0 at 0x6fc154 / the only store of a non-zero value is 0x6fd05f in 0x6fcb20, on the createKid(0x8004) success path (call 0x6fcfd8, test eax, je 0x6fd02e) / destructor 0x703570: rbx=[rdi+0x28]; [rdi+0x28]=0; call sx_xlock(rbx) with no test; sx_destroy; uma_zfree(zone 0x1afdf70) if !(flags&2) / the destructor runs once per kid after the id is released, so a second call is not reachable (releaseKid panics on lookup failure) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - no trigger found: every registered 0x8004 kid gets the ConnectionCB on the success path, and the field is cleared only by this destructor. Residual: if it were ever 0, sx_xlock(0) would fault (unlike 0x6ffd20, which checks)

**Unresolved:** a registered 0x8004 kid whose +0x28 is 0 at destroy

## I067 - SAFE-FIXED

**Question:** A release-id caller (0x24eae0) outside ipmimgr runs without holding the registry entry lock

**Evidence:** all 17 image-wide call sites of 0x24eae0 are immediately followed by 0x24eb70 (entry_unlock): 0x6c6d3->0x6c6dc, 0x6c803->0x6c80c, 0x6cee4->0x6ceed, 0xa7369->0xa7372, 0xa8baf->0xa8bb8, 0xe9e6d->0xe9e76, 0xe9f93->0xe9f9c, 0xea514->0xea51d, 0x11fecf->0x11fed8, 0x121c33->0x121c3c, 0x12208a->0x122093, 0x1b78b9->0x1b78c5, 0x1b7a50->0x1b7a59, 0x48a755->0x48a75e, 0x6f61fb->0x6f6204, 0x6f635b->0x6f636f, 0x6f6727->0x6f6742 / on each path the entry comes from a preceding lookup 0x24f1b0 or id_alloc 0x24e500 (which returns with the entry locked) / the earlier entry_unlock seen in linear order for 0xa7369/0xa8baf/0x11fecf/0x6f635b is non-dominating: 0xa72e0 verified by hand - the refcount>0 branch unlocks and returns at 0xa7343, the release path at 0xa7353 re-uses the still-held lock / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - every release-id call is paired with an immediate entry_unlock, which would panic if the lock were not held; no caller found without the entry lock

**Unresolved:** a release-id call not followed by entry_unlock, or an unlock of an entry not locked on that path

