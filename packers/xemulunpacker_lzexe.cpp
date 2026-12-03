/* Copyright (c) 2026 hors<horsicq@gmail.com>
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#include "xemulunpacker_lzexe.h"

XEmulUnpackerLZEXE::XEmulUnpackerLZEXE(QObject *pParent) : XEmulUnpacker(pParent)
{
}

QString XEmulUnpackerLZEXE::getPackerName() const
{
    return QStringLiteral("LZEXE");
}

XEmulUnpacker::OPTIONS XEmulUnpackerLZEXE::getDefaultOptions() const
{
    OPTIONS options;

    // LZEXE v0.90/v0.91 stub relocates itself upward, decompresses the LZSS
    // stream (including segment realignment steps), and applies compressed
    // segment relocations before jumping to STARTCS:STARTIP.
    options.nMaxSteps = 50000000;

    // Flat 16-bit MS-DOS MZ real-mode address space: stub executes high and
    // transfers downward into freshly decompressed code.
    options.bDetectSectionHop = true;
    options.bDetectWriteExec = true;

    return options;
}

bool XEmulUnpackerLZEXE::matchOEP(const OEP_CONTEXT &c, const OPTIONS &options) const
{
    Q_UNUSED(options)

    if (!c.bCurrIsImage) {
        return false;
    }

    // Note: LZEXE restores SS:SP right before the final OEP transfer (RELOC20),
    // so do not gate on c.nSpDelta == 0.
    // Note: Early in startup, LZEXE performs an upward RETF (CB) to jump into
    // its self-relocated copy (SUITE). Only downward transfers into written
    // code are valid OEP hand-offs.

    // Canonical LZEXE v0.90 / v0.91 exit (RELOC20 in exepack.asm):
    //   xor bx, bx
    //   cli / mov ss, si / mov sp, di / sti
    //   cs jmp far [bx]   -> 2E FF 27 (3 bytes)
    //   jmp far [bx]      -> FF 27    (2 bytes)
    if ((c.nPrevSize == 3) && (c.prev16() == 0xFF2Eu) && (c.baPrevCode.size() >= 3) && (c.baPrevCode.at(2) == 0x27)) {
        return true;
    }
    if ((c.nPrevSize == 2) && (c.prev16() == 0x27FFu)) {
        return true;
    }

    // Indirect far jump via CS:[0000h] / [0000h] (patched/custom LZEXE stubs):
    //   cs jmp far [0000h] -> 2E FF 2E 00 00 (5 bytes)
    //   jmp far [0000h]    -> FF 2E 00 00    (4 bytes)
    if ((c.nPrevSize == 5) && ((c.prev32() & 0xFFFFFFu) == 0x2EFF2Eu) && (c.baPrevCode.size() >= 5) && (c.baPrevCode.at(3) == 0x00) &&
        (c.baPrevCode.at(4) == 0x00)) {
        return true;
    }
    if ((c.nPrevSize == 4) && (c.prev16() == 0x2EFFu) && (c.baPrevCode.size() >= 4) && (c.baPrevCode.at(2) == 0x00) && (c.baPrevCode.at(3) == 0x00)) {
        return true;
    }

    // Direct far jump (JMP FAR seg:off = EA ip_lo ip_hi cs_lo cs_hi) into written code.
    if ((c.nPrevSize == 5) && (c.prev8() == 0xEA) && c.bDirtyTarget) {
        return true;
    }

    // Downward RETF (CB) into freshly unpacked code; ignores the early upward
    // self-relocation RETF into SUITE.
    if ((c.nPrevSize == 1) && (c.prev8() == 0xCB) && (c.nCurrAddress < c.nPrevAddress) && c.bDirtyTarget) {
        return true;
    }

    return false;
}