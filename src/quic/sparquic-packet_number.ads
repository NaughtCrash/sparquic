pragma SPARK_Mode (On);

with Sparquic.Types;           use Sparquic.Types;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;

--  Pluggable QUIC module: RFC 9000 Appendix A.2 & A.3 Packet Number
--  Encoding, Truncation, and Reconstruction.
package Sparquic.Packet_Number is
   Max_Packet_Number : constant U64 := Protocol_Max_Packet_Number;

   subtype Packet_Number_Value is U64      range 0 .. Max_Packet_Number;
   subtype PN_Length           is Positive range Protocol_Min_PN_Length .. Protocol_Max_PN_Length;

   --  RFC 9000 Appendix A.2: determine minimum PN byte length (1..4) so that
   --  2 * num_unacked fits in the encoded window.
   function Encoded_PN_Length
     (Full_PN       : Packet_Number_Value;
      Largest_Acked : Packet_Number_Value;
      Has_Acked     : Boolean) return PN_Length
   is
     (if not Has_Acked or else Full_PN <= Largest_Acked then
        (if    Full_PN < 2**7  then 1
         elsif Full_PN < 2**15 then 2
         elsif Full_PN < 2**23 then 3
         else                       4)
      else
        (if    Full_PN - Largest_Acked < 2**7  then 1
         elsif Full_PN - Largest_Acked < 2**15 then 2
         elsif Full_PN - Largest_Acked < 2**23 then 3
         else                                       4));

   function Truncate_PN (Full_PN : Packet_Number_Value; Len : PN_Length) return U32 is
     (case Len is
         when 1 => U32 (Full_PN mod 2**8),
         when 2 => U32 (Full_PN mod 2**16),
         when 3 => U32 (Full_PN mod 2**24),
         when 4 => U32 (Full_PN mod 2**32));

   function Spec_Decode_PN
     (Buf    : Byte_Array;
      Offset : Positive;
      Len    : PN_Length) return U32
   is
     (case Len is
         when 1 =>
           U32 (Buf (Offset)),
         when 2 =>
           U32 (Buf (Offset)) * 2**8 + U32 (Buf (Offset + 1)),
         when 3 =>
           U32 (Buf (Offset)) * 2**16
           + U32 (Buf (Offset + 1)) * 2**8
           + U32 (Buf (Offset + 2)),
         when 4 =>
           U32 (Buf (Offset)) * 2**24
           + U32 (Buf (Offset + 1)) * 2**16
           + U32 (Buf (Offset + 2)) * 2**8
           + U32 (Buf (Offset + 3)))
   with
     Pre => Buf'First = 1
       and then Offset <= Buf'Last
       and then Buf'Last - Offset + 1 >= Len;

   --  Platinum Contract_Cases + frame condition: encode low Len bytes of Full_PN.
   procedure Encode_PN
     (Full_PN : Packet_Number_Value;
      Len     : PN_Length;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Status  : out Status_Code)
   with
     Pre            => Buf'First = 1 and then Buf'Length <= Max_Datagram_Size,
     Contract_Cases =>
       (Offset > Buf'Last or else Buf'Last - Offset + 1 < Len =>
          Status = Buffer_Too_Small and then Buf = Buf'Old,
        others =>
          Status = Ok
          and then Spec_Decode_PN (Buf, Offset, Len) = Truncate_PN (Full_PN, Len)
          and then (for all I in Buf'Range =>
                      (if I < Offset or else I >= Offset + Len then
                         Buf (I) = Buf'Old (I))));

   --  Platinum Contract_Cases: decode Len big-endian bytes into Truncated.
   procedure Decode_PN_Truncated
     (Buf       : Byte_Array;
      Offset    : Positive;
      Limit     : Natural;
      Len       : PN_Length;
      Truncated : out U32;
      Status    : out Status_Code)
   with
     Pre            => Buf'First = 1
       and then Buf'Length <= Max_Datagram_Size
       and then Limit <= Buf'Last,
     Contract_Cases =>
       (Offset > Limit or else Limit - Offset + 1 < Len =>
          Status = Buffer_Too_Small and then Truncated = 0,
        others =>
          Status = Ok and then Truncated = Spec_Decode_PN (Buf, Offset, Len));

   --  RFC 9000 Appendix A.3: reconstruct full 62-bit packet number from
   --  Largest_PN (or Has_Largest = False for first packet) and Truncated (Len bytes).
   function Reconstruct_PN
     (Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Truncated   : U32;
      Len         : PN_Length) return Packet_Number_Value;

   --  Platinum Ghost Lemma: Encode_PN followed by Decode_PN_Truncated recovers Truncate_PN.
   procedure Lemma_PN_Encode_Decode
     (Full_PN : Packet_Number_Value;
      Len     : PN_Length;
      Offset  : Buffer_Index)
   with
     Ghost,
     Pre => Max_Datagram_Size - Offset + 1 >= Len;

end Sparquic.Packet_Number;
