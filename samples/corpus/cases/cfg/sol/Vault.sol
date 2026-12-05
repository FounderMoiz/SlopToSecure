pragma solidity ^0.8.0;
contract V {
  function w() public {
    require(tx.origin == owner);
  }
}
