from pwnlib.abi import ABI
from pwnlib.context import LocalContext
from pwnlib.context import context
from pwnlib.log import getLogger
from pwnlib.util.packing import flat
from pwnlib.util.packing import pack
from pwnlib.util.packing import unpack_many
from pwnlib.util.fiddling import rol, ror

log = getLogger(__name__)

# temporary constants
STATIC_ROTATION = 0x11
EMPTY_REG_FILLER = b"\x00"

registers = {
    "amd64" : {
        0 : ("rbx", False),
        8 : ("rbp", True),
        16 : ("r12", False),
        24 : ("r13", False),
        32 : ("r14", False),
        40 : ("r15", False),
        48 : ("rsp", True),
        56 : ("rip", True)
    }
}

class JmpBufFrameBuilder(dict):
    """
        uhhh

        Mapped Area 0x7f56af8ccf80 = 0x7f56af8b3000 + 0x19f80


    """

    arch = None
    frame = None
    size  = 0
    _regs = []
    endian = None
    key = None

    @LocalContext
    def __init__(self, key : int):
        if context.arch != "amd64":
            log.error("BETA: only amd64 supported") # we should support other architectures

        self.key = key
        self.arch = context.arch
        self.endian = context.endian
        self._regs = [self.registers[i][0] for i in sorted(self.registers)]
        self.update({r:0 for r in self._regs})
        self.size = len(bytes(self))

    def __setitem__(self, item, value):
        if item not in self._regs:
            log.error("Unknown register %r (not in %r)" % (item, self._regs))
        super(JmpBufFrameBuilder, self).__setitem__(item, value)
    
    def __setattr__(self, attr, value):
        if attr in JmpBufFrameBuilder.__dict__:
            super(JmpBufFrameBuilder, self).__setattr__(attr, value)
        else:
            self.set_regvalue(attr, value)

    def __getattr__(self, attr):
        if attr in self:
            return self[attr]
        raise AttributeError(attr)
    
    def __bytes__(self):
        frame = b""
        with context.local(arch=self.arch):
            for register_offset in sorted(self.register_offsets):
                if len(frame) < register_offset:
                    frame += EMPTY_REG_FILLER*(register_offset - len(frame))
                reg, is_mangled = self.registers[register_offset]
                if is_mangled:
                    frame += pack(self._mangle_ptr(self[reg]))
                else:
                    frame += pack(self[reg])
        return frame

    def __str__(self):
        return str(self.__bytes__())

    def __len__(self):
        return self.size

    def __flat__(self):
        return bytes(self)

    
    @property
    def registers(self):
        return registers[self.arch]
    
    @property
    def register_offsets(self):
        return registers[self.arch].keys()

    @property
    def pkey(self):
        # or pointer guard
        return self.key
    
    @pkey.setter
    def pkey(self, newkey):
        self.key = newkey

    def get_mangled(self):
        temp = dict(self)
        for reg, is_mangled in self.registers.values():
            if is_mangled:
                temp[reg] = self._mangle_ptr(temp[reg])
        return temp
    
    def set_regvalue(self, reg, val):
        """
        Sets a specific ``reg`` to a ``val``
        """
        self[reg] = val

    def _rol_ptr(self, n):
        return rol(n, STATIC_ROTATION, context.bits)

    def _ror_ptr(self, n ):
        return ror(n, STATIC_ROTATION, context.bits)

    def _mangle_ptr(self, n):
        return self._rol_ptr(n ^ self.key)

    def _unmangle_ptr(self, n):
        return self._ror_ptr(n) ^ self.key