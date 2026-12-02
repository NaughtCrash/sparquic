pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  Pluggable QUIC pure-SPARK cryptography:
--    * FIPS 180-4 SHA-256
--    * RFC 2104 HMAC-SHA256
--    * RFC 5869 HKDF-Extract
--    * RFC 8446 / RFC 9001 Section 5.1 HKDF-Expand-Label
package Sparquic.SHA256 is
   Block_Size  : constant := 64;
   Digest_Size : constant := 32;
   Max_Msg_Len : constant := 8192;

   subtype SHA256_Digest is Byte_Array (1 .. Digest_Size);
   subtype HKDF_Out_Len  is Positive range 1 .. Digest_Size;

   Zero_Digest : constant SHA256_Digest := [others => 0];

   function Hash (Data : Byte_Array) return SHA256_Digest with
     Pre => Data'Length <= Max_Msg_Len;

   function HMAC
     (Key  : Byte_Array;
      Data : Byte_Array) return SHA256_Digest
   with
     Pre => Key'Length <= Max_Msg_Len
       and then Data'Length <= Max_Msg_Len - Block_Size;

   function HKDF_Extract
     (Salt : Byte_Array;
      IKM  : Byte_Array) return SHA256_Digest
   with
     Pre => Salt'Length <= Max_Msg_Len
       and then IKM'Length <= Max_Msg_Len - Block_Size;

   --  RFC 8446 Section 7.1 / RFC 9001 Section 5.1:
   --  HKDF-Expand-Label(Secret, Label, "", Out_Len) for Out_Len in 1 .. 32.
   procedure HKDF_Expand_Label
     (Secret  : SHA256_Digest;
      Label   : String;
      Out_Buf : out Byte_Array)
   with
     Pre => Label'Length <= 32
       and then Out_Buf'Length >= 1
       and then Out_Buf'Length <= Digest_Size;

   --  RFC 8446 Section 7.1: HKDF-Expand-Label with explicit Context (e.g. 32-byte Transcript Hash).
   procedure HKDF_Expand_Label_Context
     (Secret  : SHA256_Digest;
      Label   : String;
      Context : Byte_Array;
      Out_Buf : out Byte_Array)
   with
     Pre => Label'Length <= 32
       and then Context'Length <= Digest_Size
       and then Out_Buf'Length >= 1
       and then Out_Buf'Length <= Digest_Size;

end Sparquic.SHA256;
