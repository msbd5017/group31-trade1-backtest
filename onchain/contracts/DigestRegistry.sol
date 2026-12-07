// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title DigestRegistry
/// @notice Append-only public registry for 32-byte commitments.
/// @dev No owner, no fees, no upgrade path. A digest can be registered once;
///      the registrant and block metadata are stored permanently.
contract DigestRegistry {
    struct Entry {
        uint64 timestamp;
        uint64 blockNumber;
        address registrant;
        string label;
    }

    mapping(bytes32 => Entry) private _entries;

    event DigestRegistered(
        bytes32 indexed digest,
        address indexed registrant,
        string label,
        uint64 timestamp
    );

    error EmptyDigest();
    error AlreadyRegistered(bytes32 digest);

    function register(bytes32 digest, string calldata label) external {
        if (digest == bytes32(0)) revert EmptyDigest();
        if (_entries[digest].timestamp != 0) revert AlreadyRegistered(digest);

        _entries[digest] = Entry({
            timestamp: uint64(block.timestamp),
            blockNumber: uint64(block.number),
            registrant: msg.sender,
            label: label
        });

        emit DigestRegistered(digest, msg.sender, label, uint64(block.timestamp));
    }

    function exists(bytes32 digest) external view returns (bool) {
        return _entries[digest].timestamp != 0;
    }

    function get(bytes32 digest) external view returns (Entry memory) {
        return _entries[digest];
    }
}
