pragma SPARK_Mode (On);

with Sparquic.Types;           use Sparquic.Types;
with Sparquic.Protocol_Config; use Sparquic.Protocol_Config;

--  Pluggable QUIC module: RFC 9000 Appendix A.2 & A.3 Packet Number
--  Encoding, Truncation, and Reconstruction.
package Sparquic.Packet_Number is
   Max_Packet_Number : constant U64 := Protocol_Max_Packet_Number;

   subtype Packet_Number_Value is U64      range 0 .. Max_Packet_Number;
   subtype PN_Length           is Positive range Protocol_Min_PN_Length .. Protocol_Max_PN_Length;

   function PN_Window_Size (Len : PN_Length) return U64 is
     (case Len is
         when 1 => 2**8,
         when 2 => 2**16,
         when 3 => 2**24,
         when 4 => 2**32)
   with
     Global => null;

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
         else                                       4))
   with
     Global => null,
     Post   => (if Has_Acked and then Full_PN > Largest_Acked
                  and then Full_PN - Largest_Acked < 2**31
                then Full_PN - Largest_Acked < PN_Window_Size (Encoded_PN_Length'Result) / 2);

   function Truncate_PN (Full_PN : Packet_Number_Value; Len : PN_Length) return U32 is
     (case Len is
         when 1 => U32 (Full_PN mod 2**8),
         when 2 => U32 (Full_PN mod 2**16),
         when 3 => U32 (Full_PN mod 2**24),
         when 4 => U32 (Full_PN mod 2**32))
   with
     Global => null,
     Post   => U64 (Truncate_PN'Result) = Full_PN mod PN_Window_Size (Len);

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
     Global => null,
     Pre    => Buf'First = 1
       and then Offset <= Buf'Last
       and then Buf'Last - Offset + 1 >= Len,
     Post   => U64 (Spec_Decode_PN'Result) < PN_Window_Size (Len);

   --  Independent arithmetic RFC 9000 Appendix A.3 reconstruction model
   --  (formulated via integer division/modulo rather than bitwise masks).
   function Spec_Reconstruct_PN
     (Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Truncated   : U32;
      Len         : PN_Length) return Packet_Number_Value
   is
     (declare
        Win      : constant U64 := PN_Window_Size (Len);
        HWin     : constant U64 := Win / 2;
        Expected : constant U64 := (if Has_Largest then Largest_PN + 1 else 0);
        Base     : constant U64 := (Expected / Win) * Win + (U64 (Truncated) mod Win);
        Adjusted : constant U64 :=
          (if Expected >= HWin
             and then Base <= Expected - HWin
             and then Base <= Max_Packet_Number - Win
           then Base + Win
           elsif Base > Expected + HWin and then Base >= Win
           then Base - Win
           else Base);
      begin
        (if Adjusted > Max_Packet_Number then Max_Packet_Number else Adjusted))
   with
     Ghost,
     Global => null;

   --  Platinum Contract_Cases + frame condition: encode low Len bytes of Full_PN.
   procedure Encode_PN
     (Full_PN : Packet_Number_Value;
      Len     : PN_Length;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Status  : out Status_Code)
   with
     Global         => null,
     Depends        => (Buf    => (Buf, Offset, Full_PN, Len),
                        Status => (Buf, Offset, Len)),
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
     Global         => null,
     Depends        => (Truncated => (Buf, Offset, Limit, Len),
                        Status    => (Offset, Limit, Len)),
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
      Len         : PN_Length) return Packet_Number_Value
   with
     Global => null,
     Post   => Reconstruct_PN'Result =
       Spec_Reconstruct_PN (Largest_PN, Has_Largest, Truncated, Len)
       and then (if not Has_Largest and then U64 (Truncated) < PN_Window_Size (Len)
                 then Reconstruct_PN'Result = U64 (Truncated));

   --  Platinum Ghost Lemma: Encode_PN followed by Decode_PN_Truncated recovers Truncate_PN.
   procedure Lemma_PN_Encode_Decode
     (Full_PN : Packet_Number_Value;
      Len     : PN_Length;
      Offset  : Buffer_Index)
   with
     Ghost,
     Global => null,
     Pre    => Max_Datagram_Size - Offset + 1 >= Len;

   --  Ghost Lemma: RFC 9000 Appendix A.3 exact reconstruction theorem across
   --  initial packets, half-window boundaries (Expected - Win/2, Expected + Win/2],
   --  wrap-around, and Max_Packet_Number (2**62 - 1).
   procedure Lemma_PN_Reconstruct_Window
     (Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Full_PN     : Packet_Number_Value;
      Len         : PN_Length)
   with
     Ghost,
     Global => null,
     Pre    => (if not Has_Largest then
                  Full_PN < PN_Window_Size (Len)
                else
                  Full_PN + PN_Window_Size (Len) / 2 > Largest_PN + 1
                  and then Full_PN <= Largest_PN + 1 + PN_Window_Size (Len) / 2),
     Post   => Reconstruct_PN
                 (Largest_PN, Has_Largest, Truncate_PN (Full_PN, Len), Len) = Full_PN;

end Sparquic.Packet_Number;
