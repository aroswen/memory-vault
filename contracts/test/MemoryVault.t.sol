// SPDX-License-Identifier: MIT
pragma solidity 0.9.0;

import {Test} from "forge-std/Test.sol";
import {MemoryVault} from "../src/MemoryVault.sol";

contract MemoryVaultTest is Test {
    uint256 constant N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
    MemoryVault mv;
    uint256 key = 0xA11CE;
    address vault;
    uint256 constant LATER = 4_000_000_000;

    function setUp() public {
        mv = new MemoryVault();
        vault = vm.addr(key);
    }

    function sign(uint256 k, address v_, uint256 i, bytes memory box) internal view returns (uint8 v, bytes32 r, bytes32 s) {
        return vm.sign(k, mv.digest(v_, i, LATER, keccak256(box)));
    }

    function write(uint256 k, uint256 i, bytes memory box) internal returns (address) {
        address who = vm.addr(k);
        (uint8 v, bytes32 r, bytes32 s) = sign(k, who, i, box);
        return mv.writePage(who, i, LATER, box, v, r, s);
    }

    function read(address page) internal view returns (bytes memory out) {
        bytes memory code = page.code;
        assertEq(uint8(code[0]), 0);
        out = new bytes(code.length - 1);
        for (uint256 i; i < out.length; ++i) out[i] = code[i + 1];
    }

    function testFuzz_roundTrip(bytes memory box, address sender) public {
        vm.assume(box.length > 0 && box.length <= 6000);
        vm.prank(sender);
        // Anyone may pay for it.
        (uint8 v, bytes32 r, bytes32 s) = sign(key, vault, 0, box);
        vm.prank(sender);
        address page = mv.writePage(vault, 0, LATER, box, v, r, s);
        assertEq(keccak256(read(page)), keccak256(box));
        assertEq(mv.pageCount(vault), 1);
        assertEq(mv.pages(vault, 0, 10)[0], page);
    }

    function test_sizeLimits() public {
        bytes memory max = new bytes(24_575);
        max[24_574] = 0xfe;
        assertEq(keccak256(read(write(key, 0, max))), keccak256(max));

        bytes memory over = new bytes(24_576);
        (uint8 v, bytes32 r, bytes32 s) = sign(key, vault, 1, over);
        vm.expectRevert(MemoryVault.PageTooLarge.selector);
        mv.writePage(vault, 1, LATER, over, v, r, s);

        (v, r, s) = sign(key, vault, 1, "");
        vm.expectRevert(MemoryVault.EmptyPage.selector);
        mv.writePage(vault, 1, LATER, "", v, r, s);
    }

    function testFuzz_strangerCannotWrite(uint256 other, bytes32 seed) public {
        other = bound(other, 1, N - 1);
        vm.assume(other != key);
        bytes memory box = abi.encode(seed);
        (uint8 v, bytes32 r, bytes32 s) = sign(other, vault, 0, box);
        vm.expectRevert(MemoryVault.BadSignature.selector);
        mv.writePage(vault, 0, LATER, box, v, r, s);
    }

    function testFuzz_garbageSignature(address target, uint8 v, bytes32 r, bytes32 s) public {
        vm.expectRevert(MemoryVault.BadSignature.selector);
        mv.writePage(target, 0, LATER, "x", v, r, s);
    }

    function test_zeroVaultIsNotOpen() public {
        // ecrecover returns the zero address on failure. That must never count as a match.
        vm.expectRevert(MemoryVault.BadSignature.selector);
        mv.writePage(address(0), 0, LATER, "x", 0, 0, 0);
    }

    function test_signatureWorksOnce() public {
        bytes memory box = "page";
        (uint8 v, bytes32 r, bytes32 s) = sign(key, vault, 0, box);
        mv.writePage(vault, 0, LATER, box, v, r, s);
        vm.expectRevert(abi.encodeWithSelector(MemoryVault.WrongIndex.selector, 1));
        mv.writePage(vault, 0, LATER, box, v, r, s);
        vm.expectRevert(MemoryVault.BadSignature.selector);
        mv.writePage(vault, 1, LATER, box, v, r, s);
    }

    function test_cannotSkipAnIndex() public {
        bytes memory box = "page";
        (uint8 v, bytes32 r, bytes32 s) = sign(key, vault, 5, box);
        vm.expectRevert(abi.encodeWithSelector(MemoryVault.WrongIndex.selector, 0));
        mv.writePage(vault, 5, LATER, box, v, r, s);
    }

    function test_mirroredSignatureRejected() public {
        bytes memory box = "page";
        (uint8 v, bytes32 r, bytes32 s) = sign(key, vault, 0, box);
        vm.expectRevert(MemoryVault.BadSignature.selector);
        mv.writePage(vault, 0, LATER, box, v == 27 ? 28 : 27, r, bytes32(N - uint256(s)));
    }

    function testFuzz_changedPageRejected(bytes memory box, uint256 at) public {
        vm.assume(box.length > 0 && box.length < 2000);
        (uint8 v, bytes32 r, bytes32 s) = sign(key, vault, 0, box);
        at = bound(at, 0, box.length - 1);
        box[at] = bytes1(uint8(box[at]) ^ 1);
        vm.expectRevert(MemoryVault.BadSignature.selector);
        mv.writePage(vault, 0, LATER, box, v, r, s);
    }

    function test_signatureBoundToChainAndContract() public {
        bytes memory box = "page";
        (uint8 v, bytes32 r, bytes32 s) = sign(key, vault, 0, box);

        MemoryVault other = new MemoryVault();
        vm.expectRevert(MemoryVault.BadSignature.selector);
        other.writePage(vault, 0, LATER, box, v, r, s);

        vm.chainId(block.chainid + 1);
        vm.expectRevert(MemoryVault.BadSignature.selector);
        mv.writePage(vault, 0, LATER, box, v, r, s);
    }

    function testFuzz_oldDraftExpires(uint256 late) public {
        uint256 until = block.timestamp + 3 days;
        bytes memory box = "draft";
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(key, mv.digest(vault, 0, until, keccak256(box)));
        vm.warp(until + bound(late, 1, 3650 days));
        vm.expectRevert(MemoryVault.Expired.selector);
        mv.writePage(vault, 0, until, box, v, r, s);
        // A later deadline cannot be written over the signed one.
        vm.expectRevert(MemoryVault.BadSignature.selector);
        mv.writePage(vault, 0, LATER, box, v, r, s);
        vm.warp(until);
        mv.writePage(vault, 0, until, box, v, r, s);
        assertEq(mv.pageCount(vault), 1);
    }

    function test_vaultsAreSeparate() public {
        write(key, 0, "a");
        write(0xB0B, 0, "b");
        write(key, 1, "c");
        assertEq(mv.pageCount(vault), 2);
        assertEq(mv.pageCount(vm.addr(0xB0B)), 1);
        assertEq(read(mv.pages(vm.addr(0xB0B), 0, 1)[0]), bytes("b"));
    }

    function testFuzz_paging(uint256 start, uint256 count) public {
        for (uint256 i; i < 7; ++i) write(key, i, abi.encodePacked("p", uint8(i)));
        address[] memory all = mv.pages(vault, 0, type(uint256).max);
        assertEq(all.length, 7);
        address[] memory some = mv.pages(vault, start, count);
        uint256 want = start >= 7 ? 0 : (count > 7 - start ? 7 - start : count);
        assertEq(some.length, want);
        for (uint256 i; i < want; ++i) assertEq(some[i], all[start + i]);
    }

    function test_pageCannotRunOrTakeMoney() public {
        // Code that would self-destruct if it were ever executed.
        address page = write(key, 0, hex"33ff");
        (bool ok, bytes memory ret) = page.call("");
        assertTrue(ok);
        assertEq(ret.length, 0);
        assertEq(read(page), hex"33ff");
        vm.deal(address(this), 1 ether);
        (ok,) = address(mv).call{value: 1}("");
        assertFalse(ok);
    }

    function test_gasForOneDay() public {
        bytes memory box = new bytes(5161);
        for (uint256 i; i < box.length; ++i) box[i] = bytes1(uint8(i * 7 + 1));
        (uint8 v, bytes32 r, bytes32 s) = sign(key, vault, 0, box);
        uint256 g = gasleft();
        mv.writePage(vault, 0, LATER, box, v, r, s);
        emit log_named_uint("gas to write one day (without calldata)", g - gasleft());
    }
}

/// Writes at random from several vaults, honestly and dishonestly.
contract Handler is Test {
    uint256 constant LATER = 4_000_000_000;
    MemoryVault public mv = new MemoryVault();
    address[] public pageOf;
    bytes32[] public hashOf;
    mapping(address => uint256) public expected;

    struct Try { address vault; uint256 index; uint256 until; uint8 v; bytes32 r; bytes32 s; }
    uint256 public forged;
    uint256 public refused;

    function honest(uint256 who, bytes memory box) external {
        if (box.length == 0 || box.length > 3000) return;
        uint256 k = bound(who, 1, 4);
        address v_ = vm.addr(k);
        uint256 i = expected[v_];
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(k, mv.digest(v_, i, LATER, keccak256(box)));
        pageOf.push(mv.writePage(v_, i, LATER, box, v, r, s));
        hashOf.push(keccak256(abi.encodePacked(hex"00", box)));
        expected[v_]++;
    }

    /// Replays a real signature, or changes one thing about it.
    function dishonest(uint256 who, uint256 what, bytes memory box, uint256 junk) external {
        if (box.length == 0 || box.length > 500) return;
        uint256 k = bound(who, 1, 4);
        Try memory a;
        a.vault = vm.addr(k);
        a.index = expected[a.vault];
        a.until = LATER;
        (a.v, a.r, a.s) = vm.sign(k, mv.digest(a.vault, a.index, a.until, keccak256(box)));
        what = bound(what, 0, 6);
        if (what == 0) a.index = a.index == 0 ? 1 : a.index - 1;
        if (what == 1) box[junk % box.length] ^= 0x01;
        if (what == 2) a.vault = vm.addr(k == 4 ? 1 : k + 1);
        if (what == 3) a.until++;
        if (what == 4) a.r = bytes32(uint256(a.r) ^ (1 << (junk % 256)));
        if (what == 5) a.s = bytes32(uint256(a.s) ^ (1 << (junk % 256)));
        if (what == 6) a.v = a.v == 27 ? 28 : 27;
        try mv.writePage(a.vault, a.index, a.until, box, a.v, a.r, a.s) { forged++; } catch { refused++; }
    }

    function count() external view returns (uint256) { return pageOf.length; }
}

contract MemoryVaultInvariants is Test {
    Handler h;

    function setUp() public {
        h = new Handler();
        targetContract(address(h));
    }

    /// Pages are never lost, changed, reordered or forged.
    function invariant_appendOnly() public view {
        assertEq(h.forged(), 0);
        uint256 total;
        for (uint256 k = 1; k <= 4; ++k) {
            assertEq(h.mv().pageCount(vm.addr(k)), h.expected(vm.addr(k)));
            total += h.expected(vm.addr(k));
        }
        assertEq(total, h.count());
        for (uint256 i; i < total; ++i) assertEq(keccak256(h.pageOf(i).code), h.hashOf(i));
        assertEq(address(h.mv()).balance, 0);
    }
}
