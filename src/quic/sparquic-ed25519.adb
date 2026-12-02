pragma SPARK_Mode (On);

with Sparquic.HW_Crypto;

package body Sparquic.Ed25519 is

   function Derive_Public_Key (Seed : Ed25519_Seed) return Ed25519_Public is
   begin
      return HW_Crypto.Ed25519_Public_Key (Seed);
   end Derive_Public_Key;

   function Sign
     (Seed : Ed25519_Seed; Message : Byte_Array) return Ed25519_Signature
   is
   begin
      return HW_Crypto.Ed25519_Sign_Bytes (Seed, Message);
   end Sign;

end Sparquic.Ed25519;
