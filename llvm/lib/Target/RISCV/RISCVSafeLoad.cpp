#include "RISCV.h"
#include "RISCVInstrInfo.h"
#include "RISCVSubtarget.h"
#include "llvm/ADT/STLExtras.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/SparseBitVector.h"
#include "llvm/CodeGen/MachineFunctionPass.h"
#include "llvm/CodeGen/TargetRegisterInfo.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/ErrorHandling.h"

using namespace llvm;



// Base : hardens every load unconditionally
static cl::opt<bool> EnableSafeLoad(
    "riscv-slh",
    cl::desc("Enable SLH load hardening (see riscv-slh-opt-* for the "
             "optimized variant)"),
    cl::init(false));

// Optimization 1 (constant address): a load whose address is fixed at
// compile time (sp/fp/x0 + constant, absolute, global) is not hardened
static cl::opt<bool> SkipConstAddrLoads(
    "riscv-slh-opt-const",
    cl::desc("Don't harden a load whose address is a compile-time constant "
             "(sp/fp/x0 + constant, lui, auipc)"),
    cl::init(false));

// Optimization 2 (any_of): a load whose base was produced by a load already
// known safe earlier in the same block doesn't need hardening: once the first
// load in the chain retires, every load after it runs on the correct path too.
// A computed value is safe if ANY of its inputs is safe
static cl::opt<bool> SkipDependentLoadsAnyOf(
    "riscv-slh-opt-dependent-anyof",
    cl::desc("Don't harden a load whose address comes from a safe load; a "
             "value is safe when ANY of its inputs is safe (our hardware)"),
    cl::init(false));

// Optimization 2 (all_of): sound-SLH baseline. 
// A computed value is safe only when ALL its inputs are safe. 
static cl::opt<bool> SkipDependentLoadsAllOf(
    "riscv-slh-opt-dependent-allof",
    cl::desc("Sound-SLH variant: don't harden a load whose address comes from "
             "a safe load; a value is safe only when ALL its inputs are safe"),
    cl::init(false));

#define DEBUG_TYPE "riscv-safe-load"
#define RISCV_SAFE_LOAD_NAME "RISC-V unconditional SLH"

namespace {
                    // base class for passes that run once per function,
                    //on real target instructions (post instruction-selection)
class RISCVSafeLoad : public MachineFunctionPass {
public:
  static char ID;
  RISCVSafeLoad() : MachineFunctionPass(ID) {}

  bool runOnMachineFunction(MachineFunction &MF) override;
  StringRef getPassName() const override { return RISCV_SAFE_LOAD_NAME; }
};
}

char RISCVSafeLoad::ID = 0; // pass the address of ID = unique tag

INITIALIZE_PASS(RISCVSafeLoad, DEBUG_TYPE, RISCV_SAFE_LOAD_NAME, false, false)

FunctionPass *llvm::createRISCVSafeLoadPass() { return new RISCVSafeLoad(); }
using UnorderedInstrPtrSet = SmallPtrSet<MachineInstr *, 16>;


// Map each integer load opcode to its safe-load equivalent.
static unsigned getSafeLoadOpcode(unsigned Opcode) {
  switch (Opcode) {
  case RISCV::LB:  return RISCV::SAFE_LB;
  case RISCV::LH:  return RISCV::SAFE_LH;
  case RISCV::LW:  return RISCV::SAFE_LW;
  case RISCV::LD:  return RISCV::SAFE_LD;
  case RISCV::LBU: return RISCV::SAFE_LBU;
  case RISCV::LHU: return RISCV::SAFE_LHU;
  case RISCV::LWU: return RISCV::SAFE_LWU;
  case RISCV::FLW: return RISCV::SAFE_FLW;
  case RISCV::FLD: return RISCV::SAFE_FLD;
  default:         return 0;
  }
}

static void clearReg(SparseBitVector<> &SafeRegMap, Register Reg, const TargetRegisterInfo *TRI) {
  SmallVector<unsigned, 4> ToReset;
  for (unsigned R : SafeRegMap) {
    if (TRI->regsOverlap(Register(R), Reg)) { // to solve register aliasing issues and keep consistency
      ToReset.push_back(R);
    }
  }
  for (unsigned R : ToReset)
    SafeRegMap.reset(R);
}

static bool isRegSafe(const SparseBitVector<> &SafeRegMap, Register Reg, const TargetRegisterInfo *TRI) {
  for (unsigned R : SafeRegMap) {
    if (TRI->regsOverlap(Register(R), Reg)) {
      return true;
    }
  }
  return false;
}



//===----------------------------------------------------------------------===//
// Constant address (-riscv-slh-opt-const)
// sp/fp/x0 + constant, lui/auipc (absolute and global addresses)
//===----------------------------------------------------------------------===//

static UnorderedInstrPtrSet findConstAddrLoads(MachineBasicBlock &MBB) {
 
  MachineFunction &MF = *MBB.getParent();
  // x8 ="fp" only when this function actually reserves it as such;
  // otherwise it's just an ordinary callee-saved GPR  sp no ambiguity
  const TargetRegisterInfo *TRI = MF.getSubtarget().getRegisterInfo();
  bool HasFP = MF.getSubtarget<RISCVSubtarget>().getFrameLowering()->hasFP(MF);

  UnorderedInstrPtrSet ConstLoads;
  SparseBitVector<> ConstRegMap; 

  // sp, fp (if reserved as frame pointer), x0, or a reg holding a constant address
  auto isConstOp = [&](const MachineInstr &MI, unsigned Idx) {
    const MachineOperand &MO = MI.getOperand(Idx);
    if (!MO.isReg())
      return false;
    Register Reg = MO.getReg();
    return Reg == RISCV::X2 || (HasFP && Reg == RISCV::X8) ||
           Reg == RISCV::X0 || isRegSafe(ConstRegMap, Reg, TRI);
  };

  for (MachineInstr &MI : MBB) {
    // LOADS
    if (getSafeLoadOpcode(MI.getOpcode())) {
      if (isConstOp(MI, 1))
        ConstLoads.insert(&MI);
      clearReg(ConstRegMap, MI.getOperand(0).getReg(), TRI);
      continue;
    }

    // lui: immediate only; auipc: pc + immediate (globals)
    // addi/addiw/slli: input register constant (the immediate always is)
    // add: both inputs constant (es lui a0, 2; add a1, sp, a0)
    bool DefIsConstAddr = false;
    switch (MI.getOpcode()) {
    case RISCV::LUI:
    case RISCV::AUIPC:
      DefIsConstAddr = true;
      break;
    case RISCV::ADDI:
    case RISCV::ADDIW:
    case RISCV::SLLI:
      DefIsConstAddr = isConstOp(MI, 1);
      break;
    case RISCV::ADD:
      DefIsConstAddr = isConstOp(MI, 1) && isConstOp(MI, 2);
      break;
    }
    // NOT LOADS - maybe more dest
    for (const MachineOperand &MO : MI.operands()) {
      if (MO.isReg() && MO.isDef() && MO.getReg().isPhysical()) {
        clearReg(ConstRegMap, MO.getReg(), TRI);
      }
    }
    if (DefIsConstAddr)
      ConstRegMap.set(MI.getOperand(0).getReg().id());
  }
  return ConstLoads;
}

//===----------------------------------------------------------------------===//
// Dependent (-riscv-slh-opt-dependent-anyof / -allof)
// + constant address with -riscv-slh-opt-const 
//===----------------------------------------------------------------------===//

// anyof - my hardware - one safe input is enough
// allof - sound-SLH baseline
static UnorderedInstrPtrSet selectLoadsDependent(MachineBasicBlock &MBB,
                                                 const UnorderedInstrPtrSet &ConstLoads) {
  // Reset per block
  UnorderedInstrPtrSet LoadsToHarden;
  SparseBitVector<> SafeRegMap;
  
  const TargetRegisterInfo *TRI = MBB.getParent()->getSubtarget().getRegisterInfo();

  for (MachineInstr &MI : MBB) {
    // LOADS
    if (getSafeLoadOpcode(MI.getOpcode())) {
      Register Dst = MI.getOperand(0).getReg();
      Register Base = MI.getOperand(1).getReg();

      bool IsDependent = isRegSafe(SafeRegMap, Base, TRI);
      clearReg(SafeRegMap, Dst, TRI);
      if (!(IsDependent || ConstLoads.contains(&MI))) {
        //not safe by dependency or constant address
        LoadsToHarden.insert(&MI);
        // from now dest is safe bc this ld is safe_ld
        SafeRegMap.set(Dst.id());
      } else if (IsDependent) {
        // constant address destination is not safe, only dependent destination is safe
        SafeRegMap.set(Dst.id());
      }
      continue;
    }

    // NOT LOADS
    // Reset at a call (anyof and allof)
    if (MI.isCall())
      SafeRegMap.clear();

    auto IsSafeUse = [&](const MachineOperand &MO) {
      return MO.isReg() && MO.isUse() && MO.getReg().isPhysical() &&
             isRegSafe(SafeRegMap, MO.getReg(), TRI);
    };
    auto IsRegUse = [&](const MachineOperand &MO) {
      return MO.isReg() && MO.isUse() && MO.getReg().isPhysical();
    };
    bool DefIsSafe;
    if (MI.isCall())
      // anything written by a call is not depency safe anymore
      DefIsSafe = false;
    else if (SkipDependentLoadsAnyOf)
      // any_of: one safe input is enough
      DefIsSafe = llvm::any_of(MI.operands(), IsSafeUse);
    else if (SkipDependentLoadsAllOf)
      // all_of: must read at least one register, and every read register safe
      DefIsSafe = llvm::any_of(MI.operands(), IsRegUse) &&
                  llvm::all_of(MI.operands(), [&](const MachineOperand &MO) {
                    return !IsRegUse(MO) || IsSafeUse(MO);
                  });
    else
      llvm_unreachable("selectLoadsDependent requires a dependent flag");

    // not in slh
    for (const MachineOperand &MO : MI.operands()) {
      //- WRITES to a register
      //es add a0, a1, a2 — a0 is being written, a1 and a2 are being read
      if (MO.isReg() && MO.isDef() && MO.getReg().isPhysical()) {
        //  RISC-V never writes part of a register so registers overlapping np
        // (x regs have no sub-registers, a 32-bit FP write NaN-boxes all 64 bits)
        if (DefIsSafe)
          SafeRegMap.set(MO.getReg().id());
        else
          clearReg(SafeRegMap, MO.getReg(), TRI);
      }
    }
  }
  return LoadsToHarden;
}

//===----------------------------------------------------------------------===//
// Naive (-riscv-slh)
// with -riscv-slh-opt-const: constant address optimization alone
//===----------------------------------------------------------------------===//

static UnorderedInstrPtrSet selectLoadsNaive(MachineBasicBlock &MBB,
                 const UnorderedInstrPtrSet &ConstLoads) {
  UnorderedInstrPtrSet LoadsToHarden;
  for (MachineInstr &MI : MBB) {
    if (getSafeLoadOpcode(MI.getOpcode()) && !ConstLoads.contains(&MI)) {
      LoadsToHarden.insert(&MI);
    }
  }
  return LoadsToHarden;
}


//===----------------------------------------------------------------------===//
// Hardening loop
//===----------------------------------------------------------------------===//

using LoadSelector = function_ref<UnorderedInstrPtrSet( MachineBasicBlock &, const UnorderedInstrPtrSet &)>;
// for every block, ask the mode which loads to harden and swap them
static bool hardenLoads(MachineFunction &MF, LoadSelector SelectLoadsToHarden) {
  const RISCVInstrInfo *TII = MF.getSubtarget<RISCVSubtarget>().getInstrInfo();

  bool MadeChange = false;
  for (MachineBasicBlock &MBB : MF) {
    UnorderedInstrPtrSet ConstLoads;
    if (SkipConstAddrLoads)
      ConstLoads = findConstAddrLoads(MBB); // if not, empty
    for (MachineInstr *MI : SelectLoadsToHarden(MBB, ConstLoads)) {
      //replace with
      MI->setDesc(TII->get(getSafeLoadOpcode(MI->getOpcode())));
       // get the instruction corresponding to this opcode from the
              // from the build time TableGen lookup table (.td)
      MadeChange = true;
    }
  }
  return MadeChange;
}


//===----------------------------------------------------------------------===//
// Entry point
//===----------------------------------------------------------------------===//
//   -riscv-slh                                   naive: every load
//   -riscv-slh -riscv-slh-opt-const              constant address
//   -riscv-slh -riscv-slh-opt-dependent-anyof    dependent (any_of, our hardware)
//   -riscv-slh -riscv-slh-opt-dependent-allof    sound-SLH baseline (all_of)
//===----------------------------------------------------------------------===//
//   -riscv-slh-opt-const can be added to either dependent variant.
//   At most one of -opt-dependent / -opt-dependent-allof.
//===----------------------------------------------------------------------===//

// inherited predifined function, main of the pass
bool RISCVSafeLoad::runOnMachineFunction(MachineFunction &MF) {
  if (!EnableSafeLoad)
    return false;
  if (SkipDependentLoadsAnyOf && SkipDependentLoadsAllOf)
    reportFatalUsageError("-riscv-slh: use at most one of "
                          "-riscv-slh-opt-dependent-anyof, "
                          "-riscv-slh-opt-dependent-allof");
  if (SkipDependentLoadsAnyOf || SkipDependentLoadsAllOf)
    return hardenLoads(MF, selectLoadsDependent);  
    return hardenLoads(MF, selectLoadsNaive);
}
