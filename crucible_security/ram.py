"""Reference RAM-gate accounting and an explicit embedding of circuit bounds.

Python interprets the primitives; Python operations are not the cost currency.
Address-bit arithmetic belongs in charged bit-operation recipes. Integer address
decoding below is exactly the ideal RAM-port operation allowed by the profile.
"""
import copy

from crucible_schemes import catalogue as c
from . import circuits, model


class Machine(circuits.Gates):
    def __init__(self, capacity_bits):
        super().__init__()
        if type(capacity_bits) is not int or capacity_bits < 1:
            raise ValueError("Positive declared RAM capacity required")
        self.capacity_bits=capacity_bits
        self.address_width=max(1,(capacity_bits-1).bit_length())
        self.read_bits=self.write_bits=0
        self._memory={}

    def _address(self, address):
        if not isinstance(address,list) or len(address) != self.address_width or any(type(x) is not int or x not in (0,1) for x in address):
            raise ValueError("Use a fixed-width address bit vector")
        result=circuits.integer(address)
        if result >= self.capacity_bits:
            raise ValueError("Address exceeds declared RAM capacity")
        return result

    def read_bit(self,address):
        index=self._address(address)
        self.read_bits+=1
        return self._memory.get(index,0)

    def write_bit(self,address,value):
        if type(value) is not int or value not in (0,1):
            raise ValueError("A memory cell contains one bit")
        index=self._address(address)
        self.write_bits+=1
        self._memory[index]=value

    def branch(self,condition):
        if type(condition) is not int or condition not in (0,1):
            raise ValueError("Branch condition must be one already-computed bit")
        self.count+=1
        return bool(condition)

    @property
    def total(self):
        return self.count+self.read_bits+self.write_bits


def from_circuit(source, root=c.ROOT):
    """Preserve a supplied circuit bound through a pinned machine-conversion proof.

    No review is inherited, and the original record/model remains embedded.
    This keeps an existing algorithm; it does not optimize its memory strategy.
    """
    model.validate(source,root)
    if source["format"] != model.CIRCUIT_FORMAT:
        raise ValueError("Only an original circuit bound can be embedded")
    result=copy.deepcopy(source)
    identifier="ram-"+source["id"]
    if len(identifier)>80: identifier="ram-"+c.digest(source)
    result.update(format=model.FORMAT,id=identifier,comparison_model_sha256=model.MODEL_SHA256)
    result["statement"] = "The source attack, implemented as the same fixed Boolean computation in the RAM-gate model, has the stated full-game success and finite budget. Its addressed RAM transfer counts are zero."
    for phase in ("preprocessing","online"):
        for action in ("read","write"):
            result["cost"][phase+"_"+action+"_bits"]="0"
    result["proof"]=model.file_pin("security/proofs/circuit-to-ram-v1.txt",root)
    pins=[source["proof"],*source["artifacts"],model.file_pin("crucible_security/ram.py",root)]
    result["artifacts"]=list({pin["path"]:pin for pin in pins}.values())
    result["dependencies"].append({"id":"machine-embedding","status":"proved-in-supplied-argument",
        "statement":"The pinned conversion executes the same fixed circuit in the RAM-gate profile, preserving all source premises and adding no addressed-memory operations."})
    result["derivation"]={"rule":"circuit-embedding-v1","source_record_sha256":c.digest(source),"source_record":copy.deepcopy(source)}
    model.validate(result,root)
    return result
