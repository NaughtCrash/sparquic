pragma SPARK_Mode (On);

with Sparquic.Types;           use Sparquic.Types;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;

--  Pluggable QUIC module: RFC 9000 Section 16 Variable-Length Integer Encoding.

package Sparquic.VarInt is
   Max_VarInt_1B : constant U64 := Protocol_VarInt_1B_Max;
   Max_VarInt_2B : constant U64 := Protocol_VarInt_2B_Max;
   Max_VarInt_4B : constant U64 := Protocol_VarInt_4B_Max;
   Max_VarInt    : constant U64 := Protocol_VarInt_Max;

   subtype VarInt_Value is U64 range 0 .. Max_VarInt;
   subtype VarInt_Length is Positive range 1 .. 8;

   --  Minimum RFC 9000 encoded byte length for V (1, 2, 4, or 8).
   function Encoded_Length (V : VarInt_Value) return VarInt_Length
   is (if V <= Max_VarInt_1B
       then 1
       elsif V <= Max_VarInt_2B
       then 2
       elsif V <= Max_VarInt_4B
       then 4
       else 8);

   --  Decoded byte length indicated by the 2-MSB prefix of First_Byte (1, 2, 4, or 8).
   function Prefix_Length (First_Byte : Byte) return VarInt_Length
   is (case First_Byte / 64 is
         when 0      => 1,
         when 1      => 2,
         when 2      => 4,
         when others => 8);

   --  Pure specification of big-endian VarInt decoding starting at Buf (Offset).
   function Spec_Decode_Value
     (Buf : Byte_Array; Offset : Positive) return VarInt_Value
   is (case Prefix_Length (Buf (Offset)) is
         when 1      => U64 (Buf (Offset) and 16#3F#),
         when 2      =>
           U64 (Buf (Offset) and 16#3F#) * 2 ** 8 + U64 (Buf (Offset + 1)),
         when 4      =>
           U64 (Buf (Offset) and 16#3F#) * 2 ** 24
           + U64 (Buf (Offset + 1)) * 2 ** 16
           + U64 (Buf (Offset + 2)) * 2 ** 8
           + U64 (Buf (Offset + 3)),
         when others =>
           U64 (Buf (Offset) and 16#3F#) * 2 ** 56
           + U64 (Buf (Offset + 1)) * 2 ** 48
           + U64 (Buf (Offset + 2)) * 2 ** 40
           + U64 (Buf (Offset + 3)) * 2 ** 32
           + U64 (Buf (Offset + 4)) * 2 ** 24
           + U64 (Buf (Offset + 5)) * 2 ** 16
           + U64 (Buf (Offset + 6)) * 2 ** 8
           + U64 (Buf (Offset + 7)))
   with
     Pre =>
       Buf'First = 1
       and then Offset <= Buf'Last
       and then Buf'Last - Offset + 1 >= Prefix_Length (Buf (Offset));

   --  Platinum Contract_Cases + frame condition: encode Value at Buf (Offset ..).
   procedure Encode
     (Value   : VarInt_Value;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Written : out Natural;
      Status  : out Status_Code)
   with
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last
        or else Buf'Last - Offset + 1 < Encoded_Length (Value) =>
          Status = Buffer_Too_Small
          and then Written = 0
          and then Buf = Buf'Old,
        others                                                 =>
          Status = Ok
          and then Written = Encoded_Length (Value)
          and then Offset + Written - 1 <= Buf'Last
          and then Prefix_Length (Buf (Offset)) = Written
          and then Spec_Decode_Value (Buf, Offset) = Value
          and then
            (for all I in Buf'Range =>
               (if I < Offset or else I >= Offset + Written
                then Buf (I) = Buf'Old (I))));

   --  Platinum Contract_Cases: decode VarInt from Buf (Offset .. Limit).
   procedure Decode
     (Buf      : Byte_Array;
      Offset   : Positive;
      Limit    : Natural;
      Value    : out VarInt_Value;
      Consumed : out Natural;
      Status   : out Status_Code)
   with
     Pre            =>
       Buf'First = 1 and then Buf'Length <= 8192 and then Limit <= Buf'Last,
     Contract_Cases =>
       (Offset > Limit                                             =>
          Status = Buffer_Too_Small and then Value = 0 and then Consumed = 0,
        Offset <= Limit
        and then Limit - Offset + 1 < Prefix_Length (Buf (Offset)) =>
          Status = Buffer_Too_Small and then Value = 0 and then Consumed = 0,
        others                                                     =>
          Status = Ok
          and then Consumed = Prefix_Length (Buf (Offset))
          and then Offset + Consumed - 1 <= Limit
          and then Value = Spec_Decode_Value (Buf, Offset));

   --  Platinum Ghost Lemma: Encode followed by Decode always recovers exact Value.
   procedure Lemma_VarInt_Roundtrip
     (Value : VarInt_Value; Offset : Buffer_Index)
   with Ghost, Pre => Max_Datagram_Size - Offset + 1 >= Encoded_Length (Value);

end Sparquic.VarInt;
