pragma SPARK_Mode (On);

package body Sparquic.Packet_Number is

   procedure Encode_PN
     (Full_PN : Packet_Number_Value;
      Len     : PN_Length;
      Buf     : in out Byte_Array;
      Offset  : Positive;
      Status  : out Status_Code)
   is
   begin
      if Offset > Buf'Last or else Buf'Last - Offset + 1 < Len then
         Status := Buffer_Too_Small;
         return;
      end if;

      case Len is
         when 1 =>
            Buf (Offset) := Byte (Full_PN mod 2**8);

         when 2 =>
            Buf (Offset)     := Byte ((Full_PN / 2**8) mod 2**8);
            Buf (Offset + 1) := Byte (Full_PN mod 2**8);

         when 3 =>
            Buf (Offset)     := Byte ((Full_PN / 2**16) mod 2**8);
            Buf (Offset + 1) := Byte ((Full_PN / 2**8) mod 2**8);
            Buf (Offset + 2) := Byte (Full_PN mod 2**8);

         when 4 =>
            Buf (Offset)     := Byte ((Full_PN / 2**24) mod 2**8);
            Buf (Offset + 1) := Byte ((Full_PN / 2**16) mod 2**8);
            Buf (Offset + 2) := Byte ((Full_PN / 2**8) mod 2**8);
            Buf (Offset + 3) := Byte (Full_PN mod 2**8);
      end case;

      Status := Ok;
   end Encode_PN;

   procedure Decode_PN_Truncated
     (Buf       : Byte_Array;
      Offset    : Positive;
      Limit     : Natural;
      Len       : PN_Length;
      Truncated : out U32;
      Status    : out Status_Code)
   is
   begin
      if Offset > Limit or else Limit - Offset + 1 < Len then
         Truncated := 0;
         Status    := Buffer_Too_Small;
         return;
      end if;

      Truncated := Spec_Decode_PN (Buf, Offset, Len);
      Status    := Ok;
   end Decode_PN_Truncated;

   function Reconstruct_PN
     (Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Truncated   : U32;
      Len         : PN_Length) return Packet_Number_Value
   is
      Expected_PN  : constant U64 := (if Has_Largest then Largest_PN + 1 else 0);
      PN_Win       : constant U64 :=
        (case Len is
            when 1 => 2**8,
            when 2 => 2**16,
            when 3 => 2**24,
            when 4 => 2**32);
      PN_HWin      : constant U64 := PN_Win / 2;
      PN_Mask      : constant U64 := PN_Win - 1;
      Trunc_U64    : constant U64 := U64 (Truncated) and PN_Mask;
      Candidate_PN : U64 := (Expected_PN and (not PN_Mask)) or Trunc_U64;
   begin
      case Len is
         when 1 =>
            pragma Assert (Trunc_U64 = U64 (Truncated) mod 2**8);
            pragma Assert ((Expected_PN and (not PN_Mask)) = (Expected_PN / 2**8) * 2**8);
            pragma Assert (Candidate_PN = (Expected_PN / 2**8) * 2**8 + Trunc_U64);
         when 2 =>
            pragma Assert (Trunc_U64 = U64 (Truncated) mod 2**16);
            pragma Assert ((Expected_PN and (not PN_Mask)) = (Expected_PN / 2**16) * 2**16);
            pragma Assert (Candidate_PN = (Expected_PN / 2**16) * 2**16 + Trunc_U64);
         when 3 =>
            pragma Assert (Trunc_U64 = U64 (Truncated) mod 2**24);
            pragma Assert ((Expected_PN and (not PN_Mask)) = (Expected_PN / 2**24) * 2**24);
            pragma Assert (Candidate_PN = (Expected_PN / 2**24) * 2**24 + Trunc_U64);
         when 4 =>
            pragma Assert (Trunc_U64 = U64 (Truncated) mod 2**32);
            pragma Assert ((Expected_PN and (not PN_Mask)) = (Expected_PN / 2**32) * 2**32);
            pragma Assert (Candidate_PN = (Expected_PN / 2**32) * 2**32 + Trunc_U64);
      end case;

      if Expected_PN >= PN_HWin
        and then Candidate_PN <= Expected_PN - PN_HWin
        and then Candidate_PN <= Max_Packet_Number - PN_Win
      then
         Candidate_PN := Candidate_PN + PN_Win;
      elsif Candidate_PN > Expected_PN + PN_HWin
        and then Candidate_PN >= PN_Win
      then
         Candidate_PN := Candidate_PN - PN_Win;
      end if;

      if Candidate_PN > Max_Packet_Number then
         return Max_Packet_Number;
      else
         return Candidate_PN;
      end if;
   end Reconstruct_PN;

   procedure Lemma_PN_Encode_Decode
     (Full_PN : Packet_Number_Value;
      Len     : PN_Length;
      Offset  : Buffer_Index)
   is
      Buf    : Datagram_Buffer := [others => 0];
      Trunc  : U32;
      Status : Status_Code;
   begin
      Encode_PN (Full_PN, Len, Buf, Offset, Status);
      pragma Assert (Status = Ok);

      Decode_PN_Truncated (Buf, Offset, Offset + Len - 1, Len, Trunc, Status);
      pragma Assert (Status = Ok);
      pragma Assert (Trunc = Truncate_PN (Full_PN, Len));
   end Lemma_PN_Encode_Decode;

   procedure Lemma_PN_Reconstruct_Window
     (Largest_PN  : Packet_Number_Value;
      Has_Largest : Boolean;
      Full_PN     : Packet_Number_Value;
      Len         : PN_Length)
   is
      Trunc : constant U32 := Truncate_PN (Full_PN, Len);
   begin
      case Len is
         when 1 =>
            pragma Assert (Reconstruct_PN (Largest_PN, Has_Largest, Trunc, 1) = Full_PN);
         when 2 =>
            pragma Assert (Reconstruct_PN (Largest_PN, Has_Largest, Trunc, 2) = Full_PN);
         when 3 =>
            pragma Assert (Reconstruct_PN (Largest_PN, Has_Largest, Trunc, 3) = Full_PN);
         when 4 =>
            pragma Assert (Reconstruct_PN (Largest_PN, Has_Largest, Trunc, 4) = Full_PN);
      end case;
   end Lemma_PN_Reconstruct_Window;

end Sparquic.Packet_Number;
