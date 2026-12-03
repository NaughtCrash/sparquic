pragma SPARK_Mode (On);

with Sparquic.Types;     use Sparquic.Types;
with Sparquic.HW_Crypto; use Sparquic.HW_Crypto;

--  Pluggable QUIC cryptography contracts:
--    * FIPS 180-4 SHA-256 (delegating compression to trusted HW_Crypto.SHA256_Digest_Bytes)
--    * Pure-SPARK RFC 2104 HMAC-SHA256 proved against Spec_HMAC_SHA256
--    * Pure-SPARK RFC 5869 HKDF-Extract
--    * Pure-SPARK RFC 8446 §7.1 / RFC 9001 §5.1 HKDF-Expand-Label proved against
--      exact HkdfLabel wire serialization Spec_TLS13_HKDF_Info
package Sparquic.SHA256 is
   Block_Size  : constant := 64;
   Digest_Size : constant := 32;
   Max_Msg_Len : constant := 8192;

   subtype SHA256_Block  is Byte_Array (1 .. Block_Size);
   subtype SHA256_Digest is Byte_Array (1 .. Digest_Size);
   subtype HKDF_Out_Len  is Positive range 1 .. Digest_Size;

   Zero_Digest : constant SHA256_Digest := [others => 0];

   function Hash (Data : Byte_Array) return SHA256_Digest with
     Global => null,
     Pre    => Data'Length <= Max_Msg_Len,
     Post   => Hash'Result = Spec_SHA256 (Normalize_Slice (Data));

   --  Independent RFC 2104 §2 HMAC-SHA256 reference model:
   --  H((K0 xor opad) || H((K0 xor ipad) || Data)).
   function Spec_HMAC_Key_Block (Key : Byte_Array) return SHA256_Block is
     (if Key'Length > Block_Size then
        [for I in 1 .. Block_Size =>
           (if I <= Digest_Size then Spec_SHA256 (Normalize_Slice (Key)) (I) else 0)]
      else
        [for I in 1 .. Block_Size =>
           (if I <= Key'Length then Key (Key'First + (I - 1)) else 0)])
   with
     Ghost,
     Global => null,
     Pre    => Key'Length <= Max_Msg_Len;

   TLS13_Prefix : constant String := "tls13 ";

   function Spec_HMAC_Inner
     (K0   : SHA256_Block;
      Data : Byte_Array) return Byte_Array
   is
     ([for I in 1 .. Block_Size + Data'Length =>
         (if I <= Block_Size then K0 (I) xor 16#36#
          else Data (Data'First + (I - Block_Size - 1)))])
   with
     Ghost,
     Global => null,
     Pre    => Data'Length <= Max_Msg_Len - Block_Size,
     Post   => Spec_HMAC_Inner'Result'First = 1
       and then Spec_HMAC_Inner'Result'Length = Block_Size + Data'Length
       and then (for all I in 1 .. Block_Size =>
                   Spec_HMAC_Inner'Result (I) = (K0 (I) xor 16#36#))
       and then (for all I in 0 .. Data'Length - 1 =>
                   Spec_HMAC_Inner'Result (Block_Size + 1 + I) =
                     Data (Data'First + I));

   function Spec_HMAC_Outer
     (K0 : SHA256_Block;
      IH : SHA256_Digest) return Byte_Array
   is
     ([for I in 1 .. Block_Size + Digest_Size =>
         (if I <= Block_Size then K0 (I) xor 16#5C#
          else IH (I - Block_Size))])
   with
     Ghost,
     Global => null,
     Post   => Spec_HMAC_Outer'Result'First = 1
       and then Spec_HMAC_Outer'Result'Length = Block_Size + Digest_Size
       and then (for all I in 1 .. Block_Size =>
                   Spec_HMAC_Outer'Result (I) = (K0 (I) xor 16#5C#))
       and then (for all I in 1 .. Digest_Size =>
                   Spec_HMAC_Outer'Result (Block_Size + I) = IH (I));

   function Spec_HMAC_SHA256
     (Key  : Byte_Array;
      Data : Byte_Array) return SHA256_Digest
   is
     (Spec_SHA256
        (Spec_HMAC_Outer
           (Spec_HMAC_Key_Block (Key),
            Spec_SHA256 (Spec_HMAC_Inner (Spec_HMAC_Key_Block (Key), Data)))))
   with
     Ghost,
     Global => null,
     Pre    => Key'Length <= Max_Msg_Len
       and then Data'Length <= Max_Msg_Len - Block_Size;

   function HMAC
     (Key  : Byte_Array;
      Data : Byte_Array) return SHA256_Digest
   with
     Global => null,
     Pre    => Key'Length <= Max_Msg_Len
       and then Data'Length <= Max_Msg_Len - Block_Size,
     Post   => HMAC'Result = Spec_HMAC_SHA256 (Key, Data);

   function HKDF_Extract
     (Salt : Byte_Array;
      IKM  : Byte_Array) return SHA256_Digest
   with
     Global => null,
     Pre    => Salt'Length <= Max_Msg_Len
       and then IKM'Length <= Max_Msg_Len - Block_Size,
     Post   => HKDF_Extract'Result =
       (if Salt'Length = 0
        then Spec_HMAC_SHA256 (Zero_Digest, IKM)
        else Spec_HMAC_SHA256 (Salt, IKM));

   --  Independent RFC 8446 §7.1 HkdfLabel + single-block counter (0x01) layout:
   --    uint16 length (big-endian)
   --    opaque label<7..255> = uint8(6 + Label'Length) || "tls13 " || Label
   --    opaque context<0..255> = uint8(Context'Length) || Context
   --    uint8 block_counter = 0x01
   function Build_TLS13_HKDF_Info
     (Out_Len : HKDF_Out_Len;
      Label   : String;
      Context : Byte_Array) return Byte_Array
   with
     Global => null,
     Pre    => Label'Length <= 32 and then Context'Length <= Digest_Size,
     Post   => Build_TLS13_HKDF_Info'Result'First = 1
       and then Build_TLS13_HKDF_Info'Result'Length =
                  11 + Label'Length + Context'Length
       and then Build_TLS13_HKDF_Info'Result (1) = 0
       and then Build_TLS13_HKDF_Info'Result (2) = Byte (Out_Len)
       and then Build_TLS13_HKDF_Info'Result (3) = Byte (6 + Label'Length)
       and then (for all I in 0 .. 5 =>
                   Build_TLS13_HKDF_Info'Result (4 + I) =
                     Byte (Character'Pos (TLS13_Prefix (1 + I))))
       and then (for all I in 0 .. Label'Length - 1 =>
                   Build_TLS13_HKDF_Info'Result (10 + I) =
                     Byte (Character'Pos (Label (Label'First + I))))
       and then Build_TLS13_HKDF_Info'Result (10 + Label'Length) =
                  Byte (Context'Length)
       and then (for all I in 0 .. Context'Length - 1 =>
                   Build_TLS13_HKDF_Info'Result (11 + Label'Length + I) =
                     Context (Context'First + I))
       and then Build_TLS13_HKDF_Info'Result
                  (11 + Label'Length + Context'Length) = 16#01#;

   Empty_HKDF_Context : constant Byte_Array (1 .. 0) := [others => 0];

   --  RFC 8446 Section 7.1 / RFC 9001 Section 5.1:
   --  HKDF-Expand-Label(Secret, Label, "", Out_Len) for Out_Len in 1 .. 32.
   procedure HKDF_Expand_Label
     (Secret  : SHA256_Digest;
      Label   : String;
      Out_Buf : out Byte_Array)
   with
     Global => null,
     Pre    => Label'Length <= 32
       and then Out_Buf'Length >= 1
       and then Out_Buf'Length <= Digest_Size,
     Post   => (for all I in 0 .. Out_Buf'Length - 1 =>
                  Out_Buf (Out_Buf'First + I) =
                    Spec_HMAC_SHA256
                      (Secret,
                       Build_TLS13_HKDF_Info
                         (Out_Buf'Length, Label, Empty_HKDF_Context)) (1 + I));

   --  RFC 8446 Section 7.1: HKDF-Expand-Label with explicit Context (e.g. 32-byte Transcript Hash).
   procedure HKDF_Expand_Label_Context
     (Secret  : SHA256_Digest;
      Label   : String;
      Context : Byte_Array;
      Out_Buf : out Byte_Array)
   with
     Global => null,
     Pre    => Label'Length <= 32
       and then Context'Length <= Digest_Size
       and then Out_Buf'Length >= 1
       and then Out_Buf'Length <= Digest_Size,
     Post   => (for all I in 0 .. Out_Buf'Length - 1 =>
                  Out_Buf (Out_Buf'First + I) =
                    Spec_HMAC_SHA256
                      (Secret,
                       Build_TLS13_HKDF_Info
                         (Out_Buf'Length, Label, Context)) (1 + I));

end Sparquic.SHA256;
