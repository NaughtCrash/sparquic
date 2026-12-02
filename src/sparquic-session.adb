pragma SPARK_Mode (On);

package body Sparquic.Session is

   --  Ghost Lemma 1: All-inactive array has Count_Active_Prefix = 0.
   procedure Lemma_Empty_Count
     (Entries : Session_Array;
      Up_To   : Session_Count)
   with
     Ghost,
     Subprogram_Variant => (Decreases => Up_To),
     Pre  => (for all I in 1 .. Up_To => not Entries (I).Active),
     Post => Count_Active_Prefix (Entries, Up_To) = 0
   is
   begin
      if Up_To > 0 then
         Lemma_Empty_Count (Entries, Up_To - 1);
      end if;
   end Lemma_Empty_Count;

   --  Ghost Lemma 2: All-active array has Count_Active_Prefix = Up_To.
   procedure Lemma_Full_Count
     (Entries : Session_Array;
      Up_To   : Session_Count)
   with
     Ghost,
     Subprogram_Variant => (Decreases => Up_To),
     Pre  => (for all I in 1 .. Up_To => Entries (I).Active),
     Post => Count_Active_Prefix (Entries, Up_To) = Up_To
   is
   begin
      if Up_To > 0 then
         Lemma_Full_Count (Entries, Up_To - 1);
      end if;
   end Lemma_Full_Count;

   --  Ghost Lemma 3: If an active slot exists in 1 .. Up_To, Count_Active_Prefix >= 1.
   procedure Lemma_Active_Implies_Positive
     (Entries : Session_Array;
      Idx     : Session_Index;
      Up_To   : Session_Count)
   with
     Ghost,
     Subprogram_Variant => (Decreases => Up_To),
     Pre  => Idx <= Up_To and then Entries (Idx).Active,
     Post => Count_Active_Prefix (Entries, Up_To) >= 1
   is
   begin
      if Idx < Up_To then
         Lemma_Active_Implies_Positive (Entries, Idx, Up_To - 1);
      end if;
   end Lemma_Active_Implies_Positive;

   --  Ghost Lemma 4: Exact effect of modifying a single entry on Count_Active_Prefix.
   procedure Lemma_Count_Single_Update
     (Old_Entries : Session_Array;
      New_Entries : Session_Array;
      Changed_Idx : Session_Index;
      Up_To       : Session_Count)
   with
     Ghost,
     Subprogram_Variant => (Decreases => Up_To),
     Pre  => (for all J in Session_Index =>
                (if J /= Changed_Idx then New_Entries (J).Active = Old_Entries (J).Active)),
     Post =>
       (if Changed_Idx > Up_To then
          Count_Active_Prefix (New_Entries, Up_To) = Count_Active_Prefix (Old_Entries, Up_To)
        elsif not Old_Entries (Changed_Idx).Active and New_Entries (Changed_Idx).Active then
          Count_Active_Prefix (New_Entries, Up_To) = Count_Active_Prefix (Old_Entries, Up_To) + 1
        elsif Old_Entries (Changed_Idx).Active and not New_Entries (Changed_Idx).Active then
          Count_Active_Prefix (New_Entries, Up_To) + 1 = Count_Active_Prefix (Old_Entries, Up_To)
        else
          Count_Active_Prefix (New_Entries, Up_To) = Count_Active_Prefix (Old_Entries, Up_To))
   is
   begin
      if Up_To > 0 then
         Lemma_Count_Single_Update (Old_Entries, New_Entries, Changed_Idx, Up_To - 1);
      end if;
   end Lemma_Count_Single_Update;

   procedure Initialize (T : out Session_Table) is
   begin
      T := (Entries => [others => Empty_Entry], Count => 0);
      Lemma_Empty_Count (T.Entries, Max_Sessions);
   end Initialize;

   procedure Find_Peer
     (T     : Session_Table;
      Peer  : Endpoint;
      Found : out Boolean;
      Idx   : out Session_Index)
   is
   begin
      Found := False;
      Idx   := Session_Index'First;

      for I in Session_Index loop
         pragma Loop_Invariant
           (for all J in 1 .. I - 1 =>
              not (T.Entries (J).Active and then T.Entries (J).Peer = Peer));
         if T.Entries (I).Active and then T.Entries (I).Peer = Peer then
            Found := True;
            Idx   := I;
            return;
         end if;
      end loop;
   end Find_Peer;

   procedure Upsert_Peer
     (T      : in out Session_Table;
      Peer   : Endpoint;
      Idx    : out Session_Index;
      Status : out Status_Code)
   is
      Found       : Boolean;
      Old_Entries : constant Session_Array := T.Entries with Ghost;
   begin
      Find_Peer (T, Peer, Found, Idx);
      if Found then
         Status := Ok;
         return;
      end if;

      for I in Session_Index loop
         pragma Loop_Invariant (T.Entries = Old_Entries);
         pragma Loop_Invariant (for all J in 1 .. I - 1 => T.Entries (J).Active);
         if not T.Entries (I).Active then
            T.Entries (I) :=
              (Active     => True,
               Peer       => Peer,
               State      => Active_UDP,
               Packets_Rx => 0,
               Packets_Tx => 0,
               Bytes_Rx   => 0,
               Bytes_Tx   => 0);
            Lemma_Count_Single_Update (Old_Entries, T.Entries, I, Max_Sessions);
            T.Count := T.Count + 1;
            Idx     := I;
            Status  := Ok;
            return;
         end if;
      end loop;

      Lemma_Full_Count (T.Entries, Max_Sessions);
      Idx    := Session_Index'First;
      Status := Table_Full;
   end Upsert_Peer;

   procedure Record_Rx
     (T          : in out Session_Table;
      Idx        : Session_Index;
      Byte_Count : Datagram_Length)
   is
      Old_Entries : constant Session_Array := T.Entries with Ghost;
   begin
      T.Entries (Idx).Packets_Rx :=
        Saturating_Add (T.Entries (Idx).Packets_Rx, 1);
      T.Entries (Idx).Bytes_Rx :=
        Saturating_Add (T.Entries (Idx).Bytes_Rx, U64 (Byte_Count));
      Lemma_Count_Single_Update (Old_Entries, T.Entries, Idx, Max_Sessions);
   end Record_Rx;

   procedure Record_Tx
     (T          : in out Session_Table;
      Idx        : Session_Index;
      Byte_Count : Datagram_Length)
   is
      Old_Entries : constant Session_Array := T.Entries with Ghost;
   begin
      T.Entries (Idx).Packets_Tx :=
        Saturating_Add (T.Entries (Idx).Packets_Tx, 1);
      T.Entries (Idx).Bytes_Tx :=
        Saturating_Add (T.Entries (Idx).Bytes_Tx, U64 (Byte_Count));
      Lemma_Count_Single_Update (Old_Entries, T.Entries, Idx, Max_Sessions);
   end Record_Tx;

   procedure Remove_Peer
     (T      : in out Session_Table;
      Peer   : Endpoint;
      Status : out Status_Code)
   is
      Found       : Boolean;
      Idx         : Session_Index;
      Old_Entries : constant Session_Array := T.Entries with Ghost;
   begin
      Find_Peer (T, Peer, Found, Idx);
      if not Found then
         Status := Peer_Not_Found;
         return;
      end if;

      Lemma_Active_Implies_Positive (T.Entries, Idx, Max_Sessions);
      T.Entries (Idx) := Empty_Entry;
      Lemma_Count_Single_Update (Old_Entries, T.Entries, Idx, Max_Sessions);
      T.Count := T.Count - 1;
      Status  := Ok;
   end Remove_Peer;

end Sparquic.Session;
