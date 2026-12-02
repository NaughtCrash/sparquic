pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  Pluggable QUIC module: Pure SPARK FIPS 180-4 SHA-512 (Ed25519) & SHA-384 / HMAC / HKDF (TLS 1.3).
package Sparquic.SHA512 is
   Digest_Size     : constant := 64;
   Digest_384_Size : constant := 48;
   Block_Size      : constant := 128;
   Max_Msg_Len_384 : constant := 8192;

   subtype SHA512_Digest is Byte_Array (1 .. Digest_Size);
   subtype SHA384_Digest is Byte_Array (1 .. Digest_384_Size);
   Zero_Digest_512 : constant SHA512_Digest := [others => 0];
   Zero_Digest_384 : constant SHA384_Digest := [others => 0];

   function Hash (Data : Byte_Array) return SHA512_Digest with
     Pre => Data'Length <= 65_536;

   function Hash_384 (Data : Byte_Array) return SHA384_Digest with
     Pre => Data'Length <= Max_Msg_Len_384;

   function HMAC_384
     (Key  : Byte_Array;
      Data : Byte_Array) return SHA384_Digest
   with
     Pre => Key'Length <= Max_Msg_Len_384
       and then Data'Length <= Max_Msg_Len_384 - Block_Size;

   function HKDF_Extract_384
     (Salt : Byte_Array;
      IKM  : Byte_Array) return SHA384_Digest
   with
     Pre => Salt'Length <= Max_Msg_Len_384
       and then IKM'Length <= Max_Msg_Len_384 - Block_Size;

   procedure HKDF_Expand_Label_384
     (Secret  : SHA384_Digest;
      Label   : String;
      Out_Buf : out Byte_Array)
   with
     Pre => Label'Length <= 32
       and then Out_Buf'Length >= 1
       and then Out_Buf'Length <= Digest_384_Size;

   procedure HKDF_Expand_Label_Context_384
     (Secret  : SHA384_Digest;
      Label   : String;
      Context : Byte_Array;
      Out_Buf : out Byte_Array)
   with
     Pre => Label'Length <= 32
       and then Context'Length <= Digest_384_Size
       and then Out_Buf'Length >= 1
       and then Out_Buf'Length <= Digest_384_Size;

end Sparquic.SHA512;
