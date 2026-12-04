pragma solidity ^0.6.0;
contract Vault {
  address owner;
  function withdraw(uint amt) public {
    require(tx.origin == owner);
    msg.sender.call{value: amt}("");
  }
  function lucky() public view returns (uint) { return uint(keccak256(abi.encodePacked(block.timestamp))) % 10; }
}
