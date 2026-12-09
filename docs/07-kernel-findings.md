# Kernel findings registry

Every classified finding from the offline PS4 14.04 kernel audit, in ID order.
Exported automatically from the approved research record on 2026-12-06 08:33.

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

## I068 - SAFE-BOUNDED

**Question:** I065 resolved: [[X+0x60]+0x28] at 0x6f4e45 is a SceIpmiMgrConnectionCB (zone 0x1afdf70)

**Evidence:** X = [rbp-0x2d0], filled by lookup 0x6f65f0 type 0x8001 at 0x6f42dc and 0x6f4bcf -> X is a 0x8001 kid / 0x6f4d57 rbx=[X+0x60] (TAILQ first); 0x6f4d9f rbx=[rbx+0x28] (next) / the 0x8001 kid queue at +0x60 links ConnectionCB objects with next at ConSx+0x28 / prev at ConSx+0x30: 0x6fc8e6 [ConSx+0x30]=[kid+0x68], 0x6fc8f7 [[kid+0x68]]=ConSx, 0x6fc909 [kid+0x68]=ConSx+0x28 / validations before the assignment 0x6f4dbe-0x6f4e35: [rbx+0x198] object with [obj+4]==0, [rbx+0x48]==1, [rbx+0x4c]==softc+0x88, [rbx+0x20]&0xffff0004==0x2010004, [rbx+0x38] and [rbx+0x3c] vs pid / 0x6f4e45 [0x8002kid+0x28]=rbx; 0x6f4e49 0x6fe0b0(rbx); 0x6f4e55 [rbx+0x460]=0x8002kid / 0x6ffd20 NULL-checks +0x28 and frees it to its own zone 0x1afdf70 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - the type and zone match the destructor; when the 0x8001 queue has fewer than 2 elements the stored value is NULL and the destructor skips it. Residual: no TAILQ_REMOVE of the element was observed in the assigning block and the ownership marker ConSx+0x460 is not checked by the validations, so the queue-ownership semantics are not fully established (no double free demonstrated)

**Unresolved:** the same ConSx assigned to two kids (double ownership) and both destructors freeing it

## I069 - SAFE-BOUNDED

**Question:** I068 resolved: the ConSx handed to a 0x8002 kid can be handed out a second time (double ownership)

**Evidence:** assignment block 0x6f4d57-0x6f4e69: the loop reads [X+0x60] then walks [rbx+0x28] (0x6f4d9f) and locks each element (0x6f4dac sx_xlock); no TAILQ_REMOVE or head update exists - ConSx+0x28/+0x30 and [0x8001kid+0x60] are left intact / after the assignment 0x6f4e61-0x6f4e69 recompute [ConSx+0x20] = ([..] & 0xff00fffd) / 0x20002, which CLEARS bit 0x10000; the validation at 0x6f4df2-0x6f4dfc requires ([rbx+0x20] & 0xffff0004) == 0x2010004, so any later walk rejects the same element / [ConSx+0x460] = 0x8002kid is an ownership marker that the validations never check / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - a second assignment is excluded by the flags clear at 0x6f4e61. Residual: the ConSx stays linked in the 0x8001 kid queue after being freed by 0x6ffd20; a later walk would sx_xlock the freed object before any liveness check, and no drain of the +0x60 queue was found in 0x7034f0

**Unresolved:** a second walk that locks the freed ConSx, or a second assignment if the flags are ever restored

## I070 - SUSPICIOUS

**Question:** I069 resolved for reachability: the freed ConSx left linked in the 0x8001 kid queue is walked again - use-after-free candidate

**Evidence:** walker 0x7035f0: 0x7038be r12=[0x8001kid+0x60]; loop 0x703909 r12=[r12+0x28] (reads the link of the current element), 0x70391b sx_xlock(r15) BEFORE any liveness check, then 0x703920 [r15+0x198], 0x703936 [r15+0x460] / walker callers: 0x6fca2f in 0x6fc160, 0x704bc6 in 0x704bb0, 0x70be0c in proc_exit 0x70bcf0 / proc_exit order: type 0x8002 loop 0x70bd51 calls 0x700bc0, which calls releaseKid 0x6f66b0 (sites 0x70d99/0x701b67/0x701cb9), BEFORE the type 0x8001 loop at 0x70bde7 -> 0x7035f0 / releaseKid at refcount 0 calls 0x6ffd20 which sx_destroy + uma_zfree(0x1afdf70, [0x8002kid+0x28]) without unlinking it from 0x8001kid+0x60 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SUSPICIOUS - the path is exact, but it is not demonstrated that the 0x8002 release in the proc_exit loop reaches refcount 0 and frees the ConSx before the 0x8001 walk runs (would need runtime confirmation); if it does, 0x703909/0x70391b read and lock freed memory

**Unresolved:** a walk of 0x8001kid+0x60 after any ConSx in it was freed

## I071 - SUSPICIOUS

**Question:** I070 resolved for the refcount question: the 0x8001 queue link holds no reference, so the 0x8002 kid can free the ConSx before the 0x8001 walk - UAF stays a candidate

**Evidence:** proc_exit 0x70bcf0 order: type-0x8002 loop 0x70bd51 calls 0x700bc0 per id; inside 0x700bc0 the 0x8002 release is at 0x701cb9 (edi=r15d, esi=0x8002) and the associated ConnectRequest is then freed (0x701bb3 uma_zfree zone 0x1afdf80, 0x701bca uma_zfree zone 0x1afdf78); the type-0x8004 loop 0x70bdbc calls 0x703fe0; the type-0x8001 loop 0x70bde7 calls 0x7035f0 at 0x70be0c / kid refcount: init 1 at 0x6f5fa6, inc at 0x6f6677 (successful lookup), dec at 0x6f6711 (releaseKid); the queue link stores raw ConSx pointers (0x6fc8f7, 0x6fc909) and the hand-off at 0x6f4e45 does no refcount operation - the link holds no reference to the ConSx or the 0x8002 kid / no TAILQ_REMOVE of the ConSx from 0x8001kid+0x60 exists in the assignment block or in 0x6ffd20 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SUSPICIOUS - no reference excludes the free and no unlink exists, so if the 0x8002 refcount reaches 0 at 0x701cb9 the ConSx is freed synchronously (0x6ffd20) before 0x7035f0 walks and locks it (0x703909/0x70391b). Not CONFIRMED: the refcount value at 0x701cb9 (other holders such as open fds/sessions and their teardown order) and the [kid+4]==1 state at that moment are not established

**Unresolved:** refcount 0 reached at 0x701cb9 while the ConSx is still linked

## I072 - SUSPICIOUS

**Question:** I071 resolved for the holder question: no persistent reference to the 0x8002 kid exists inside ipmimgr, so 0x701cb9 is likely the last reference - the ConSx free before the 0x8001 walk is likely

**Evidence:** 19 direct lookup 0x6f65f0 sites request type 0x8002 (0x6f535a, 0x6f7685, 0x6f7bd4, 0x6fb180, 0x6fb628, 0x6ffaec, 0x700c04, 0x7057d0, 0x705c11, 0x706276, 0x7074d8, 0x70788e, 0x707932, 0x707af9, 0x707cf3, 0x70b166, 0x70b6ac, 0x70ff2d, 0x7110c6); every containing function also calls releaseKid 0x6f66b0 / a store-scan of the looked-up 0x8002 kid pointer finds only stack locals ([rbp-...] in 0x6f51a0/0x6f7520/0x6faf40/0x6ffab0/0x700bc0/0x705780/0x705b00/0x70b660), never a heap, fd or session structure / proc_exit 0x70bcf0 runs the 0x8002 loop (0x70bd51 -> 0x700bc0, releaseKid at 0x701cb9) before the 0x8001 loop (0x70bde7 -> 0x7035f0) / no TAILQ_REMOVE of the ConSx from 0x8001kid+0x60 anywhere / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SUSPICIOUS - the holder enumeration inside ipmimgr finds none, which strengthens the UAF candidate, but the final steps are still unproven: the [kid+4]==1 state at 0x701cb9, and possible holders outside ipmimgr (fd/session layer) whose teardown order relative to ipmimgr_proc_exit is not established

**Unresolved:** refcount 0 at 0x701cb9 with [kid+4]==1 while the ConSx is still linked

## I073 - SUSPICIOUS

**Question:** I072 resolved for [kid+4]: it is the dead marker; the proc_exit 0x8002 path marks the kid dead at 0x700d81 immediately before releaseKid at 0x700d99, and no fd/session holder of a 0x8002 kid exists in ipmimgr

**Evidence:** 0x6f62c0 (mark dead): lookup 0x24f1b0; if [rax+4]==1 return 2; else 0x6f632c [rax+4]=1; if [rax]==0 release_id 0x6f635b; entry_unlock / lookup 0x6f65f0 refuses a dead kid: 0x6f6654 cmp dword [rax+4],1; jne success; ==1 returns 2 / releaseKid destroys only if 0x6f6717 cmp dword [rbx+4],1 and the refcount decrement reached 0 / proc_exit path: 0x700d81 call 0x6f62c0(edi=r15d,0x8002) then 0x700d99 call 0x6f66b0(edi=r15d,0x8002); a second 0x8002 release exists at 0x701cb9 / 0x8002 kid pointers are stored only in stack locals (I072) - no fd/session structure found / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SUSPICIOUS - [kid+4]==1 is evidenced for the 0x700d99 release, so a refcount-0 there would free the ConSx; the 0x701cb9 release has no mark-dead in the same function; exit1() ordering versus the process_exit handler and the 1:1 lookup/release pairing remain unproven

**Unresolved:** a refcount-0 release of a dead-marked 0x8002 kid whose ConSx is still linked in the 0x8001 queue

## I074 - SUSPICIOUS

**Question:** I073 resolved for exit1 ordering: process_exit runs BEFORE fd teardown, so fd-held references are still alive during ipmimgr_proc_exit

**Evidence:** exit1 = fn 0x205390 (file string 0x7b5a8c kern_exit.c) / 0x20564e lea rdi,[process_exit]; 0x205655 call 0x224e10 (eventhandler_invoke) -> ipmimgr_proc_exit 0x70bcf0 runs here / after it: 0x2056f4 call 0x3ba6c0, 0x2056f9 call 0x3bceb0, 0x2057a5 call 0xc2b20 on [r13+0x2c8], 0x2057cc call 0xc4900 / 0x2057d4 lea rdi,[process_exit_fd_closed]; call 0x224e10 / 0x205916 process_exit_vmspace_exited / so fd teardown is between process_exit and process_exit_fd_closed / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SUSPICIOUS - the fds are still open when ipmimgr_proc_exit runs, so any fd-held reference to the 0x8002 kid keeps its refcount > 1 at 0x700d99/0x701cb9; however no ipmimgr code was found storing the 0x8002 kid into fd private data, so whether an fd references this kid is unproven. If it does not, the refcount is 1 and the ConSx is freed before the 0x8001 walk

**Unresolved:** the owning 0x8002 kid has no fd reference at process_exit

## I075 - SUSPICIOUS

**Question:** I074 resolved for fd private data: the ipmimgr op entry 0x706560 has no static reference anywhere, so the fd association could not be established - UAF chain stays unproven

**Evidence:** searched for every form of reference to 0x706560: absolute qword 0xffffffffcad8e560 (0 hits), 32-bit RVA 0x706560 (0 hits), rip-relative disp32 (xref_global: only 0x708aba, a self-call inside fn 0x706560, plus one false positive at 0x70654c mov edi,0xf) / the ipmimgr string 0xb27f76 also has no rip-relative reference / exit1 ordering (I074): process_exit invoked at 0x20564e, fd teardown after, process_exit_fd_closed at 0x2057d4 / no persistent 0x8002 kid reference exists in ipmimgr (I072); [kid+4] dead marker set before the 0x700d99 release (I073) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SUSPICIOUS - no fd association was found (the entry is presumably registered at runtime), no remaining reference excludes the free, and the complete flow is not shown. What remains: the runtime registration of 0x706560 (cdevsw/sysent) and the refcount value at the release

**Unresolved:** the owning 0x8002 kid has no fd reference at process_exit, making the release the last one

## I076 - SUSPICIOUS

**Question:** I075 resolved for the registration: the op entry 0x706560 is registered at runtime; an fd can only hold a 0x8002 kid reference through a lookup, and no persistent lookup holder exists - refcount at the 0x700d99 release is 1

**Evidence:** the only static reference to 0x706560 is its own recursive call at 0x708aba (no qword, no 32-bit RVA, no rip-relative lea in the image) / init 0x70bec0: [0x1afdf60]=0x24e220("SceIpmiMgr") (0x70bec4-0x70bed3), then the SLSx malloc [0x1afdf68] (0x70bef9) and the three uma zones [0x1afdf70/78/80] (0x70bf6e/0x70bfa1/0x70bfd4); the file ops table itself is not statically referenced / refcount of a 0x8002 kid can only be incremented at 0x6f6677 (lookup 0x6f65f0), and lookups are pid-restricted (0x6f6671 cmp r12d,[rbx+0x10]); all 19 type-0x8002 lookup sites are transient and store the pointer only in stack locals (I072) / at proc_exit the 0x8002 path does 0x6f62c0 mark-dead at 0x700d81 (sets [kid+4]=1 at 0x6f632c) then releaseKid at 0x700d99 on the same id in the same block / exit1 0x205390 invokes process_exit at 0x20564e before fd teardown (I074) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SUSPICIOUS - the analysis now indicates refcount 1 -> 0 at 0x700d99 with [kid+4]==1, which would free the ConSx before the 0x8001 walk at 0x70391b; it is still not a complete proof because the identity of the ConSx-owning kid among the enumerated 0x8002 ids and the absence of concurrent lookups at exit are argued, not demonstrated

**Unresolved:** an outstanding lookup reference at the release (none found) or an unlink of the ConSx (none found)

## I077 - SUSPICIOUS

**Question:** I076 resolved as far as static analysis allows: [ConSx+0x460] is the owning 0x8002 kid pointer, and its identity with the id processed by the 0x700d81/0x700d99 block cannot be proven statically

**Evidence:** [ConSx+0x460] writes: 0x6f4e55 mov [rbx+0x460], rax (rax=[rbp-0x2d8] = the 0x8002 kid object) and 0x6fe0c2 mov [rdi+0x460], 0 in the 0x6fe0b0 reset; reads in the 0x8001 walker 0x7035f0: 0x703936, 0x70397f, 0x7039d0 (then 0x703942 cmp dword [rcx+4],0 - the kid state field, not its id) / the marker is a pointer, while the release side uses an id: proc_exit 0x70bcf0 enumerates type-0x8002 ids via 0x24e3f0 (0x70bd51) and calls 0x700bc0(edi=id) per entry; inside, r15d is that id and 0x700d81 calls 0x6f62c0(r15d,0x8002) then 0x700d99 releaseKid(r15d,0x8002) / no code compares [ConSx+0x460]+8 (the kid id) with r15d / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SUSPICIOUS - the chain stops here: the owner is processed because the loop visits every live 0x8002 id, but no static evidence ties that id to [ConSx+0x460], and the refcount value at the release stays runtime-dependent

**Unresolved:** runtime shows the ConSx freed at 0x6ffd20 while the same address is later locked at 0x70391b

## I078 - SAFE-FIXED

**Question:** The 14.04 credential syscall handlers (setuid/seteuid/setgid/setegid/setgroups/setreuid/setregid) can change cr_uid/cr_ruid/cr_svuid/cr_groups without a dominating privilege check, or mishandle widths/refcounts

**Evidence:** sysent 0x1102b70 stride 0x30: 23 setuid -> 0x392180 (priv 0x32), 181 -> 0x392930 (0x34), 182 -> 0x392b50 (0x35), 183 -> 0x392760 (0x33), 80 setgroups -> 0x392cf0 -> impl 0x392da0 (0x36), 126 -> 0x3930a0 (0x37), 127 -> 0x393370 (0x38) / each handler: reads p_ucred = [proc+0x40] (0x39249e), copies it into a 0x128-byte buffer via 0x392490 (refcount 1 at +0; groups array at +0x118/+0x120 with hold/release), locks [proc+0xf8] (0x379010), compares the requested id with cred fields, calls priv_check 0x164520(cred,priv,0) only when the id is not the current/real/saved one, tests the result and abandons the copy on error, otherwise writes the fields and installs [proc+0x40]=copy (0x3923b6) / ids are full 32-bit dwords from the syscall arg (mov r15d,[rsi]), no truncation / setgroups: count checked against [0x22cc468]+1 = 0x400 at 0x392dc2 (jb error, unsigned), temp array sized to the count (0x392e8a-0x392eb6, cmp 0xfff), copyin 0x392d5f into count*4 bytes / Sony pre-bookkeeping 0x16a1b0 stores the target id at [obj+0x110] and sets [obj+0x30]/=0x80, gated by [curthread+0xdf] bit0 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - the privilege check dominates the field writes and the p_ucred install in all seven handlers; the group count is bounded and sized; uid/gid are 32-bit and not truncated; refcount helpers are called in pairs

**Unresolved:** a handler path that installs the modified cred without the priv_check, or indexes the groups array beyond its count

## I079 - SAFE-BOUNDED

**Question:** The Sony credential bookkeeping helpers 0x16a180/0x16a1e0/0x16a210/0x16a240/0x16a270 and the [curthread+0xdf] bit0 gating can be cleared by user code or write unvalidated values

**Evidence:** helpers write fixed fields of the object at [curthread+0x418] (0xfc130: mov rax,gs:[0]; mov rax,[rax+0x418]): 0x16a180 [obj+0x118]=gid,[obj+0x31]/=2; 0x16a1b0 [obj+0x110]=uid,[obj+0x30]/=0x80; 0x16a1e0 [obj+0xdc]=egid,[obj+0x30]/=8; 0x16a210 [obj+0xd0]=euid,[obj+0x30]/=1; 0x16a240 [obj+0xe0]=regid,[obj+0x30]/=0x10; 0x16a270 [obj+0xd4]=reuid,[obj+0x30]/=2 / the object is an audit record: 0xfc150 is in audit.c (string 0x792ffa) and allocates from zone 0x219fdb8 under the audit mutex 0x219fd90, storing the event type at [rec+4] / bit0 gating: set at 0xfc5fa or byte [r13+0xdf],1 after [r13+0x418]=record (0xfc5f1); cleared at 0xfc651 and byte [rbx+0xdf],0xfe in 0xfc620; the record is created at syscall entry (0x630 in fn 0x390) and torn down at syscall exit (0x673 in fn 0x390), plus exit1 (0x205571) / user code cannot reach thread+0xdf: no syscall writes it (only kernel paths 0x3c7/0xf84/0x14abc6/0xfc5fa/0xfc651 touch that byte) / values are 32-bit ids from the validated credential handlers (I078) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - fixed field offsets, no user-controlled index, and bit0 is set/cleared only by kernel code; the recorded ids come from the set* handlers after their own validation

**Unresolved:** a user-reachable write to [curthread+0xdf] or an index derived from user data

## I080 - SAFE-BOUNDED

**Question:** 0x16a300 has a heap overflow: it reuses [audit_record+0x120] without comparing the new group count with the old allocation size

**Evidence:** 0x16a300: rax=[rec+0x120]; if rax!=0 jump 0x16a34d (reuse, no size check); else malloc(count*4) at 0x16a334-0x16a346; then copy count dwords from r15 into [rec+0x120] at 0x16a370-0x16a384; the old count is stored at [rec+0x128] (0x16a386) but never compared / reachability: the audit record lives only for one syscall (created 0xfc4f0 at 0x630 in fn 0x390, torn down 0xfc620 at 0x673), and 0x16a300 is called once per setgroups (0x392dec), so [rec+0x120] is NULL at entry and the reuse branch is not reachable / the count is bounded by 0x400 at 0x392dc2 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - the unchecked reuse is a latent hardening gap only: the per-syscall record lifetime means the array is always freshly allocated, so no overflow occurs. Note: 0xfc150 does not explicitly zero +0x120 (relies on the zone zeroing)

**Unresolved:** an audit record surviving between two setgroups calls (e.g. if the syscall-exit teardown is ever skipped)

## I081 - SAFE-BOUNDED

**Question:** priv_check 0x164520 can be bypassed for the credential syscall privileges (0x32-0x38) via a uid==0 shortcut or an out-of-range table index

**Evidence:** fn 0x164520(rdi=cred, esi=priv): 0x164530 calls 0x318530(cred,priv) - it compares [cred+0x30] with 0x1a5c110 (prison0) and returns 0 if equal, else indexes a prison-privilege table 0x7d6000 by priv-5 (unsigned bound 0x1f4 at 0x318549) and reads [prison+0xf8]/[prison+0x100] / if the first call is non-zero, deny unless a MAC hook [0x1a41158] is registered (it is 0 in the dump) / the root shortcut block 0x164557 is gated by the dword at 0x21AD2AC, which is 0 in the dump, so it is disabled: it would grant for [cred+4]==0 (or [cred+8]==0 for priv 3/4/0xa0) / main table 0x7a315c indexed by priv-2, unsigned bound 0x2ae at 0x16458b: 460 entries -> deny (0x16453b), 222 -> 0x1645a2, 3 -> 0x1645e4, 1 -> 0x1645af (always grant, priv 0x1f1), 1 -> 0x1645ee (priv 0x2b0) / privileges 0x32-0x38 -> 0x1645a2: grant iff 0x3b3270(cred)==1, and 0x3b3270 returns bit 62 of [cred+0x60] ((rax>>0x3e)&1) / on grant a MAC hook [0x1a410c8] is called if non-NULL (it is 0 in the dump) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - no out-of-range index is possible (unsigned bounds on both tables, negative priv denied), the root shortcut is disabled in this image, and privileges 0x32-0x38 require bit 62 of the credential flags [cred+0x60]. A WebProcess cred (sandboxed, bit 62 clear) gets EPERM. Residual: the root shortcut is runtime-tunable through the 0x21AD2AC global, and bit 62 is set by the credential layer (not audited here)

**Unresolved:** the 0x21AD2AC global is set at runtime and a sandboxed cred has cr_uid==0, or bit 62 is set for an unprivileged cred

## I082 - SAFE-BOUNDED

**Question:** A user-reachable path can set bit 62 of [cred+0x60], making an unprivileged credential pass the 0x3b3270 check used by priv_check for privileges 0x32-0x38

**Evidence:** the only instruction that sets bit 62 on a credential: 0x4893b or qword ptr [rdi + 0x60], rax with rax=0x4000000000000000 at 0x48931, where rdi=[0x1b2a348] (boot credential pointer; dump value 0xffffcf6c0422fa00) preceded by a bzero of the cred fields at 0x48925 / no clearing instruction exists: no and-mask on [r+0x60] with a complement mask and no movabs 0xbfffffffffffffff anywhere in the image / bit 62 of cred+0x60 is consumed at 0x3b3278 (priv_check 0x164520 for priv 0x32-0x38) / adjacent privilege words: cred+0x68 tested by 0x3b3750 (bt 0x3e), 0x3b37b0 (bt 0x3d, bt 0x38), 0x3b3920 (bit 57 via shr 0x39); cred+0x58 typed by 0x3b3430 (==0x3800000000000007) and 0x3b3570 (range check) / other movabs 0x4000000000000000 uses are unrelated objects: 0x241a20 ([r12+0xf8]) and 0x5e8760 ([rax+0x20]) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - no user-reachable setter exists and no clearing site was found; bit 62 marks the boot credential as privileged and is inherited only through credential copies. The other bits of +0x60 were not decoded (only bit 62 has a located consumer on that word)

**Unresolved:** a syscall or cred-copy path that sets bit 62 on a user credential

## I083 - SAFE-BOUNDED

**Question:** Syscall 601 (handler 0x115260) overflows a buffer or dereferences a user pointer directly

**Evidence:** 0x115260 frame sub rsp,0xa8 + 5 pushes (0xd0 total, canary [rbp-0x30]); 14 copyin/copyout calls: 0x1152f8 (len 0x48 -> [rbp-0xa0]), 0x11596e (0x18), 0x115a28 (0x18), 0x115f09 (0x20), 0x116078 (0x18 -> [rbp-0xb8]), 0x1160c5 (0x40), 0x116171 (0x40), plus 0x1159cf/0x11613e (len 0x480 into malloc(0x480) buffers at 0x11599a/0x1160ed), copyouts 0x1158b0 (8), 0x115ae5 (0x480 from the 0x480 buffer), 0x115e47 (4), 0x116294 (8), 0x11641d (variable: r13d user length, js rejects negative, rax=(int64)r13d, cmp rax,0x28, cmovb r12,rax with r12=0x28 at 0x116389 -> len=min(r13,0x28) from [rbp-0xa0]) / user pointers only reach copyin rdi (r15/r12/r13) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - immediate lengths fit the 0xd0 frame or the exactly-sized 0x480 heap buffers; the one variable length is clamped to 0x28; no direct user dereference

**Unresolved:** a length exceeding capacity on any path

## I084 - SAFE-BOUNDED

**Question:** Syscall 568 (handler 0x0a6bf0) copies a user count that overflows the destination or double-frees its buffers

**Evidence:** 0x0a6c3b cmp dword [uap+0x18],0xb / ja error (count <= 0xb); 0x0a6cf1 malloc(count*0x18) and 0x0a6d2e copyin(len=count*0x18) into exactly that buffer / copyouts 0x0a7000 and 0x0a71ad (len = count*0x18, src = [obj+0x20], dst = user -> copyout validates) / free blocks: 0x0a6d47/53/5f, 0x0a70b2/be/ca, 0x0a716a, 0x0a71c2/ce/da/e6, 0x0a72a0/ac/b7/c3 free rbx, [rbp-0x58], [rbp-0x60], [rbp-0x48]; each cleanup block frees each pointer once / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - the count is capped at 0xb before every multiplication, the copyin destination is malloc(count*0x18), the copyouts go to user destinations, and no double free was found in the cleanup blocks

**Unresolved:** a count above 0xb reaching the shift, or the same slot freed twice on one path

## I085 - SAFE-BOUNDED

**Question:** jitshm_create syscall 533 (handler 0x106ed0) has a privilege bypass or double-free of its allocations

**Evidence:** 0x106ed0: entry calls 0x3b3750(cred) at 0x106efc (bit 62 of [cred+0x68]) and branches on the result at 0x106f01/0x106f03 / 3 mallocs (0x106ffd, 0x10701b, 0x107187) and 3 frees (0x1070a5, 0x1070b0, 0x107255) / no copyin/copyout in the handler / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - the credential check at entry dominates the allocations, no user copy exists in this handler, and the frees are paired error-path cleanups (two adjacent frees after the two adjacent mallocs, one for the later allocation)

**Unresolved:** an allocation created before the privilege check or freed twice

## I086 - SAFE-BOUNDED

**Question:** Syscall 621 (handler 0x263650) has unbalanced locks, a reentrancy deadlock, or an unsafe indirect call

**Evidence:** 0x263650 frame 0x28 + 5 pushes; no copyin/copyout, no malloc/free; 0x379010/0x3792c0 lock pairs around each block; eventhandler invoke 0x224e10 and deregister 0x224eb0; indirect calls through [rbx+0x28] / [rcx+8] on registered handler structures; 0x231c90 and 0x76b7d0 on the init path / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - no user input is copied in this handler, each 0x379010 lock is followed by a 0x3792c0 unlock in the same block, and the indirect calls target registered kernel handlers

**Unresolved:** a lock without an unlock on one path, or a user-controlled pointer used for the indirect call

## I087 - SAFE-BOUNDED

**Question:** physhm_open syscall 629 (handler 0x28f400) double-frees its buffers or frees an uninitialised pointer

**Evidence:** malloc(0x400) at 0x28f4b5; free at 0x28f790 after cmp ebx,9 / jbe (the type pre-filter already established in the engagement); cleanup block 0x28fcc9-0x28fd2d: uma_zfree(0x222a5b0, r14), free([r12+0x20]), uma_zfree(0x222a5a8, r12), then free(r15) with r15 zeroed at 0x28fd17 (free(NULL)) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - the frees are in distinct cleanup blocks, the pointer freed at 0x28fd2d is explicitly NULL, and the type filter reuses the prior engagement result (types 0-9 pre-filtered)

**Unresolved:** the same pointer freed on one path twice

## I088 - SAFE-BOUNDED

**Question:** Syscall 390 (handler 0x02dd90, kern_environment) copyouts more bytes than the kernel source buffer holds (info leak)

**Evidence:** copyout 0x02df23: len = min(strlen([rbx+0x10])+1, [rbx+0x18]) (0x02df09 inc, 0x02df0c cmp, 0x02df0f cmova) / copyout 0x02e115: len = [rbp-0x38] accumulated bytes, each chunk min(remaining dst size, strlen+1) at 0x02dfe7-0x02dfed, filled by memcpy 0xac0 at 0x02e01e into the destination buffer at 0x1b28dd8 array / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - both lengths are clamped by the source string length or the accumulated bounded length before copyout

**Unresolved:** a copyout length exceeding the filled kernel buffer

## I089 - SAFE-BOUNDED

**Question:** Syscall 652 (handler 0x206f30) has an unbalanced sx lock or an unsafe copyout

**Evidence:** 0x206f30: one copyout at 0x207884 (mov edx,4 at 0x20787c; src [rbp-0x34]; dst rbx from [rax+8]) / sx_xlock 0xa3840 once at 0x20708e; sx_xunlock 0xa3a00 at 0x207264, 0x2072bd, 0x20739e, 0x2073ff (multiple error-path exits) and one at 0x206fea before the lock (a different lock instance or a callee-held lock) / 0x3792c0 x14 with no 0x379010 in this slice - the function boundary may cut the other half / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - the copyout length is an immediate 4 into a stack slot inside the frame; the lock pattern is lock + per-error-exit unlocks. Lock pairing was not path-verified (the linear slice is cut at a call boundary)

**Unresolved:** a path returning while the 0x20708e lock is held

## I090 - SAFE-FIXED

**Question:** Syscall 165 (handler 0x3b5ae0) has an unbounded or overflowing copy

**Evidence:** 0x3b5ae0: copyin at 0x3b5b66 (len 0xc -> [rbp-0x48]), 0x3b5c97 (len 4), 0x3b5d3c (len 4), 0x3b5de2 (len 8), 0x3b5e79 (len 8) and copyout at 0x3b5ee4 (len 0xc from [rbp-0x48]); frame 0x28 + 5 pushes (0x50); [rbp-0x38]+8 ends exactly at the canary slot rbp-0x30 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/FIXED - every length is an immediate (0xc/4/4/8/8/0xc) and every buffer is inside the 0x50-byte frame without touching the canary

**Unresolved:** a length exceeding the stack buffer

## I091 - SAFE-BOUNDED

**Question:** Syscall 562 (handler 0x262600) deadlocks or leaks a lock

**Evidence:** 0x262600 frame 0xf8; no copyin/copyout, no malloc/free; 0x379010 x6 and 0x3792c0 x13 in the slice (lock/unlock pairs around blocks; the function boundary cuts the listing so the counts are partial) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - no user pointer, copy or heap object is involved; the lock sequence is the usual lock/check/unlock pattern. Path-level lock balance was not proven

**Unresolved:** a path returning with a lock held

## I092 - SAFE-BOUNDED

**Question:** Syscall 482 (handler 0x12e6c0, uipc_shm.c) double-frees the pointer r15 or leaks its allocations

**Evidence:** 0x12e6c0: malloc(0x400) at 0x12e776; malloc(0x28) at 0x12eb93; frees at 0x12e851 (r12), 0x12ea0d (r15) and 0x12eaf9 (r15) / the two r15 frees are on mutually exclusive branches: 0x12e9f6 test rax,rax / 0x12e9fd je 0x12eae4 leads to the 0x12eaf9 free, while the fall-through frees r15 at 0x12ea0d and jumps away at 0x12eadf to 0x12ebf2 / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - branch-exclusive frees, no copy site in this handler

**Unresolved:** a path that reaches both r15 frees

## I093 - INCOMPLETE

**Question:** Syscall 45 (handler 0x11e130, kern_ktrace.c) leaks or double-releases a per-element lock

**Evidence:** 0x11e130: no copyin/copyout, no malloc/free; list traversal where each element has its own lock at [element+0xf8] (0x11e346 lea rbx,[r15+0xf8]; 0x11e35e sx_xlock; 0x11e320 sx_xunlock; next at [r15+0xc8]); the slice shows 7 x 0x379010 and 9 x 0x3792c0 because different elements are locked/unlocked

**Validation:** INCOMPLETE - per-element lock/unlock pairs are visible but release on every path was not proven, and the 2 extra unlocks in the linear slice were not resolved to specific elements

**Unresolved:** an exit path holding an element lock

## I094 - SAFE-BOUNDED

**Question:** Syscall 209 (handler 0x20cb10) overflows the stack buffer with a user count

**Evidence:** 0x20cb36 ebx=[uap+8] count; 0x20cb3c cmp rbx,0x401 / jb -> no extra check; for count >= 0x401 the global limit 0x22cc47c (value 0x310c) is checked at 0x20cb51-0x54; 0x20cb5a shl rbx,3 (count*8); 0x20cb5e cmp r15d,0x21 / jb 0x20cb84 -> stack buffer [rbp-0x130] (0x100 bytes end exactly at the canary rbp-0x30); else malloc(count*8) at 0x20cb7a; copyin 0x20cbbc into that buffer with len=count*8 / copyout 0x20d0f0 len 2 (mov edx,2 at 0x20e5) / kernel_1404.bin (base 0xffffffffca688000)

**Validation:** SAFE/BOUNDED - count < 0x21 uses a 0x100-byte stack area exactly matching 0x20*8 and stops at the canary; larger counts always allocate count*8 before the copyin, so capacity equals the length

**Unresolved:** a path where the stack buffer is used with count >= 0x21

