// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @title MerkleRegistry
/// @notice Append-only public registry of Merkle roots with on-chain inclusion proofs.
/// @dev No owner, no fees, no upgrade path. A root can be registered once.
///      Tree spec: leaves are 32-byte record digests; node = sha256(left || right);
///      leaf count must be a power of two; proof length must equal log2(leafCount);
///      bit k of the leaf index selects the sibling order at level k.
contract MerkleRegistry {
    struct Entry {
        uint64 timestamp;
        uint64 blockNumber;
        address registrant;
        uint256 leafCount;
        string label;
    }

    mapping(bytes32 => Entry) private _roots;

    event RootRegistered(
        bytes32 indexed root,
        address indexed registrant,
        uint256 leafCount,
        string label,
        uint64 timestamp
    );

    error EmptyRoot();
    error InvalidLeafCount(uint256 leafCount);
    error AlreadyRegistered(bytes32 root);
    error UnknownRoot(bytes32 root);
    error ProofTooLong(uint256 length);
    error DepthMismatch(uint256 proofLength, uint256 leafCount);
    error IndexOutOfRange(uint256 index, uint256 leafCount);

    function registerRoot(bytes32 root, uint256 leafCount, string calldata label) external {
        if (root == bytes32(0)) revert EmptyRoot();
        if (leafCount == 0 || (leafCount & (leafCount - 1)) != 0) {
            revert InvalidLeafCount(leafCount);
        }
        if (_roots[root].timestamp != 0) revert AlreadyRegistered(root);

        _roots[root] = Entry({
            timestamp: uint64(block.timestamp),
            blockNumber: uint64(block.number),
            registrant: msg.sender,
            leafCount: leafCount,
            label: label
        });

        emit RootRegistered(root, msg.sender, leafCount, label, uint64(block.timestamp));
    }

    function rootExists(bytes32 root) external view returns (bool) {
        return _roots[root].timestamp != 0;
    }

    function getRoot(bytes32 root) external view returns (Entry memory) {
        return _roots[root];
    }

    function verifyInclusion(
        bytes32 root,
        bytes32 leaf,
        bytes32[] calldata proof,
        uint256 index
    ) external view returns (bool) {
        Entry storage entry = _roots[root];
        if (entry.timestamp == 0) revert UnknownRoot(root);
        if (proof.length > 63) revert ProofTooLong(proof.length);
        if ((1 << proof.length) != entry.leafCount) {
            revert DepthMismatch(proof.length, entry.leafCount);
        }
        if (index >= entry.leafCount) revert IndexOutOfRange(index, entry.leafCount);

        bytes32 current = leaf;
        for (uint256 k = 0; k < proof.length; k++) {
            if (index & 1 == 0) {
                current = sha256(abi.encodePacked(current, proof[k]));
            } else {
                current = sha256(abi.encodePacked(proof[k], current));
            }
            index >>= 1;
        }
        return current == root;
    }
}