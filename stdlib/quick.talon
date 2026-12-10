# Quick helpers for common payload work.
#
# Everything here is a function of values the caller already has: no address is
# guessed and nothing is read from a target. Include it with:
#
#   include "stdlib/quick.talon"

# The base a leaked address implies, given that symbol's offset in the libc.
define function leak_to_base(leak, symbol_offset)
    return leak - symbol_offset
end

# The address of a symbol once the base is known.
define function symbol_address(base, symbol_offset)
    return base + symbol_offset
end

# Padding to a saved return address, then an address to return to.
define function ret2addr(offset, address)
    return cyclic(offset) + p64(address)
end

# The same with a `ret` in front, for a function reached straight from an
# overflow: it enters one word off what the ABI expects.
define function ret2addr_aligned(offset, address)
    return cyclic(offset) + p64(0x401016) + p64(address)
end

# A line of a repeated character, for output that a reader can scan.
define function rule(width)
    let line = ""
    for i in 0..width
        line = line + "-"
    end
    return line
end

# Print a heading with a rule under it.
define function heading(title)
    print(title)
    print(rule(len(title)))
end

# How far apart two addresses are, as a positive number.
define function distance(a, b)
    if a > b
        return a - b
    end
    return b - a
end
