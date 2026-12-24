// SPDX-License-Identifier: MIT
pragma solidity 0.9.0;

/// @title Aroswen MemoryVault
/// @notice Keeps locked memory pages. A page is written once and can never be changed or removed.
/// @dev A vault is an address whose key is derived in the user's browser. Only that key can add a page.
///      Anyone may send the transaction and pay the gas. The sender gets no rights over the vault.
///      There is no owner, no upgrade, no pause and no way to hold funds.
contract MemoryVault {
    error EmptyPage();
    error PageTooLarge();
    error WrongIndex(uint256 expected);
    error Expired();
    error BadSignature();
    error StoreFailed();

    event PageWritten(address indexed vault, uint256 indexed index, address page);

    /// @notice Largest page in bytes. Contract code may be 24,576 bytes and the first is a STOP opcode.
    uint256 public constant MAX_PAGE = 24_575;

    bytes32 private constant DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 private constant PAGE_TYPEHASH = 
        keccak256("Page(address vault,uint256 index,uint256 deadline,bytes32 boxHash)");

    /// @dev Half of the secp256k1 order. A larger `s` is the mirrored form of a valid signature.
    uint256 private constant HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    mapping(address vault => address[] pages) private _pages;

    /// @notice Add the next page to a vault.
    /// @param index Must equal the current page count, so a signature works exactly once.
    /// @param deadline Last second the signature is valid, so an old draft cannot be published later.
    /// @param box The locked page. The contract cannot read it.
    function writePage(address vault, uint256 index, uint256 deadline, bytes calldata box, uint8 v, bytes32 r, bytes32 s)
        external
        returns (address page)
    {
        if (box.length == 0) revert EmptyPage();
        if (box.length > MAX_PAGE) revert PageTooLarge();
        if (block.timestamp > deadline) revert Expired();

        address[] storage list = _pages[vault];
        if (index != list.length) revert WrongIndex(list.length);

        if (uint256(s) > HALF_N) revert BadSignature();
        address signer = ecrecover(digest(vault, index, deadline, keccak256(box)), v, r, s);
        if (signer == address(0) || signer != vault) revert BadSignature();

        page = _store(box);
        list.push(page);
        emit PageWritten(vault, index, page);
    }

    /// @notice How many pages a vault has.
    function pageCount(address vault) external view returns (uint256) {
        return _pages[vault].length;
    }

    /// @notice Addresses holding the pages, oldest first. A page is the code at its address after the first byte.
    function pages(address vault, uint256 start, uint256 count) external view returns (address[] memory out) {
        address[] storage list = _pages[vault];
        uint256 total = list.length;
        if (start >= total) return out;
        uint256 left = total - start;
        if (count > left) count = left;
        out = new address[](count);
        for (uint256 i; i < count; ++i) out[i] = list[start + i];
    }

    /// @notice The EIP-712 hash the vault key signs. Bound to this chain and this contract.
    function digest(address vault, uint256 index, uint256 deadline, bytes32 boxHash) public view returns (bytes32) {
        bytes32 domain = keccak256(
            abi.encode(DOMAIN_TYPEHASH, keccak256("Aroswen MemoryVault"), keccak256("1"), block.chainid, address(this))
        );
        return keccak256(abi.encodePacked(hex"1901", domain, keccak256(abi.encode(PAGE_TYPEHASH, vault, index, deadline, boxHash))));
    }

    /// @dev Stores bytes as the code of a new contract. The leading 00 is STOP, so the page can never run.
    ///      Init code: PUSH3 size, DUP1, PUSH1 11, PUSH0, CODECOPY, PUSH0, RETURN. That is 11 bytes.
    function _store(bytes calldata box) private returns (address page) {
        bytes memory init = abi.encodePacked(hex"62", uint24(box.length + 1), hex"80600b5f395ff3", hex"00", box);
        assembly ("memory-safe") {
            page := create(0, add(init, 32), mload(init))
        }
        if (page == address(0)) revert StoreFailed();
    }
}
