pragma SPARK_Mode (On);

package body Sparquic.CID_Hash with
  SPARK_Mode => On
is

   function CID_Hash32 (DCID : Connection_ID) return U32 is
      H : U32 := 16#811C_9DC5#;
   begin
      for I in 1 .. DCID.Length loop
         pragma Loop_Invariant (True);
         H := (H xor U32 (DCID.Data (I))) * 16#0100_0193#;
      end loop;
      return H;
   end CID_Hash32;

   procedure Insert_Bucket_Slot
     (Buckets     : in out CID_Bucket_Array;
      Slot_Bucket : in out Slot_Bucket_Array;
      Idx         : Conn_Idx_Range;
      Start_B     : CID_Bucket_Index)
   is
      B : CID_Bucket_Index := Start_B;
   begin
      for Step in CID_Bucket_Index loop
         pragma Loop_Invariant
           (B = (if Start_B + Step < CID_Hash_Buckets then Start_B + Step
                 else Start_B + Step - CID_Hash_Buckets));
         pragma Loop_Invariant
           (Buckets = Buckets'Loop_Entry and then Slot_Bucket = Slot_Bucket'Loop_Entry);
         --  Every bucket probed so far (circular range [Start_B, Start_B + Step)) is occupied.
         pragma Loop_Invariant
           (for all X in CID_Bucket_Index =>
              (if (X >= Start_B and then X < Start_B + Step)
                 or else X < Start_B + Step - CID_Hash_Buckets
               then Buckets (X) /= 0));
         if Buckets (B) = 0 then
            Buckets (B) := Idx;
            Slot_Bucket (Idx) := B + 1;
            return;
         end if;
         B := Next_Bucket (B);
      end loop;
      pragma Assert (for all X in CID_Bucket_Index => Buckets (X) /= 0);
   end Insert_Bucket_Slot;

   procedure Remove_Bucket_Slot
     (Buckets : in out CID_Bucket_Array;
      Tombs   : in out CID_Tomb_Array;
      B_Pos   : CID_Bucket_Pos;
      Idx     : Conn_Idx_Range)
   is
   begin
      if B_Pos > 0 then
         declare
            B      : constant CID_Bucket_Index := B_Pos - 1;
            Next_B : constant CID_Bucket_Index :=
              (if B = CID_Hash_Buckets - 1 then 0 else B + 1);
         begin
            if Buckets (B) = Idx then
               Buckets (B) := 0;
               Tombs (B) := True;
               if Buckets (Next_B) = 0 and then not Tombs (Next_B) then
                  declare
                     Cur : CID_Bucket_Index := B;
                  begin
                     for Back in CID_Bucket_Index loop
                        pragma Loop_Invariant (True);
                        exit when Buckets (Cur) /= 0 or else not Tombs (Cur);
                        Tombs (Cur) := False;
                        Cur :=
                          (if Cur = 0 then CID_Hash_Buckets - 1 else Cur - 1);
                     end loop;
                  end;
               end if;
            end if;
         end;
      end if;
   end Remove_Bucket_Slot;

   procedure Insert_Alt_Slot
     (Alt_Hash    : in out Alt_Hash_Matrix;
      Alt_Bucket  : in out Alt_Bucket_Matrix;
      Alt_Buckets : in out CID_Bucket_Array;
      Idx         : Conn_Idx_Range;
      Alt_CID     : Connection_ID)
   is
      H   : constant U32 := CID_Hash32 (Alt_CID);
      B   : CID_Bucket_Index := CID_Bucket_Index (H and CID_Hash_Mask);
      Reg : Alt_Reg_Index := Alt_Reg_Index'First;
      Got : Boolean := False;
   begin
      for K in Alt_Reg_Index loop
         pragma Loop_Invariant (not Got);
         if Alt_Bucket (Idx, K) > 0 and then Alt_Hash (Idx, K) = H then
            return;
         elsif Alt_Bucket (Idx, K) = 0 then
            Reg := K;
            Got := True;
            exit;
         end if;
      end loop;
      if not Got then
         return;
      end if;

      for Step in CID_Bucket_Index loop
         pragma Loop_Invariant
           (Alt_Buckets = Alt_Buckets'Loop_Entry
            and then Alt_Bucket = Alt_Bucket'Loop_Entry
            and then Alt_Hash = Alt_Hash'Loop_Entry);
         if Alt_Buckets (B) = 0 then
            Alt_Buckets (B) := Idx;
            Alt_Bucket (Idx, Reg) := B + 1;
            Alt_Hash (Idx, Reg) := H;
            exit;
         end if;
         B := Next_Bucket (B);
      end loop;
   end Insert_Alt_Slot;

   procedure Clear_Conn_Alt_Buckets
     (Alt_Hash    : in out Alt_Hash_Matrix;
      Alt_Bucket  : in out Alt_Bucket_Matrix;
      Alt_Buckets : in out CID_Bucket_Array;
      Alt_Tombs   : in out CID_Tomb_Array;
      Idx         : Conn_Idx_Range)
   is
   begin
      for K in Alt_Reg_Index loop
         declare
            AB_Pos : constant CID_Bucket_Pos := Alt_Bucket (Idx, K);
         begin
            Alt_Hash (Idx, K) := 0;
            Alt_Bucket (Idx, K) := 0;
            Remove_Bucket_Slot (Alt_Buckets, Alt_Tombs, AB_Pos, Idx);
         end;
         pragma Loop_Invariant
           ((for all K2 in Alt_Reg_Index'First .. K =>
               Alt_Hash (Idx, K2) = 0 and then Alt_Bucket (Idx, K2) = 0)
            and then (for all J in Conn_Idx_Range =>
                        (for all K2 in Alt_Reg_Index =>
                           (if J /= Idx then
                              Alt_Hash (J, K2) = Alt_Hash'Loop_Entry (J, K2)
                              and then Alt_Bucket (J, K2) = Alt_Bucket'Loop_Entry (J, K2))))
            and then (for all B in CID_Bucket_Index =>
                        Alt_Buckets (B) = Alt_Buckets'Loop_Entry (B)
                        or else (Alt_Buckets'Loop_Entry (B) = Idx and then Alt_Buckets (B) = 0)));
      end loop;
   end Clear_Conn_Alt_Buckets;

end Sparquic.CID_Hash;
