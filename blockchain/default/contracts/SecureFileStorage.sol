// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

contract SecureFileStorage {

    uint256 public fileCount;

    struct FileRecord {
        uint256 fileId;
        address owner;
        string ipfsCID;
        uint256 uploadedAt;
        bool exists;
    }

    mapping(uint256 => FileRecord) private files;

    mapping(uint256 => mapping(address => bool))
        private accessPermissions;

    event FileRegistered(
        uint256 indexed fileId,
        address indexed owner,
        string ipfsCID
    );

    event AccessGranted(
        uint256 indexed fileId,
        address indexed recipient
    );

    event AccessRevoked(
        uint256 indexed fileId,
        address indexed recipient
    );

    modifier fileExists(uint256 _fileId) {
        require(files[_fileId].exists, "File does not exist");
        _;
    }

    modifier onlyOwner(uint256 _fileId) {
        require(
            files[_fileId].owner == msg.sender,
            "Only file owner allowed"
        );
        _;
    }

    function registerFile(
        string calldata _ipfsCID
    ) external returns (uint256) {

        require(bytes(_ipfsCID).length > 0, "CID cannot be empty");

        fileCount++;

        files[fileCount] = FileRecord({
            fileId: fileCount,
            owner: msg.sender,
            ipfsCID: _ipfsCID,
            uploadedAt: block.timestamp,
            exists: true
        });

        emit FileRegistered(fileCount, msg.sender, _ipfsCID);

        return fileCount;
    }

    function grantAccess(
        uint256 _fileId,
        address _recipient
    ) external fileExists(_fileId) onlyOwner(_fileId) {

        require(_recipient != address(0), "Invalid recipient");
        require(_recipient != msg.sender, "Recipient is owner");

        accessPermissions[_fileId][_recipient] = true;

        emit AccessGranted(_fileId, _recipient);
    }

    function revokeAccess(
        uint256 _fileId,
        address _recipient
    ) external fileExists(_fileId) onlyOwner(_fileId) {

        accessPermissions[_fileId][_recipient] = false;

        emit AccessRevoked(_fileId, _recipient);
    }

    function canAccess(
        uint256 _fileId,
        address _user
    ) external view fileExists(_fileId) returns (bool) {

        return (
            files[_fileId].owner == _user ||
            accessPermissions[_fileId][_user]
        );
    }

    function getFile(
        uint256 _fileId
    ) external view fileExists(_fileId)
      returns (
        uint256,
        address,
        string memory,
        uint256
      )
    {
        FileRecord memory file = files[_fileId];

        return (
            file.fileId,
            file.owner,
            file.ipfsCID,
            file.uploadedAt
        );
    }
}