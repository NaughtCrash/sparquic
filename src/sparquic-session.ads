pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

package Sparquic.Session is
   Max_Sessions : constant := 64;

   subtype Session_Index is Positive range 1 .. Max_Sessions;
   subtype Session_Count is Natural  range 0 .. Max_Sessions;

   type Session_Entry is record
      Active     : Boolean       := False;
      Peer       : Endpoint      := Null_Endpoint;
      State      : Session_State := Idle;
      Packets_Rx : U64           := 0;
      Packets_Tx : U64           := 0;
      Bytes_Rx   : U64           := 0;
      Bytes_Tx   : U64           := 0;
   end record;

   Empty_Entry : constant Session_Entry :=
     (Active     => False,
      Peer       => Null_Endpoint,
      State      => Idle,
      Packets_Rx => 0,
      Packets_Tx => 0,
      Bytes_Rx   => 0,
      Bytes_Tx   => 0);

   type Session_Array is array (Session_Index) of Session_Entry;

   type Session_Table is record
      Entries : Session_Array := [others => Empty_Entry];
      Count   : Session_Count := 0;
   end record;

   --  Platinum Ghost Model: exact count of active entries in 1 .. Up_To
   function Count_Active_Prefix
     (Entries : Session_Array;
      Up_To   : Session_Count) return Session_Count
   is
     (if Up_To = 0 then 0
      else Count_Active_Prefix (Entries, Up_To - 1)
           + (if Entries (Up_To).Active then 1 else 0))
   with
     Ghost,
     Subprogram_Variant => (Decreases => Up_To),
     Post => Count_Active_Prefix'Result <= Up_To;

   function Count_Active (T : Session_Table) return Session_Count is
     (Count_Active_Prefix (T.Entries, Max_Sessions))
   with Ghost;

   function Has_Unique_Peers (T : Session_Table) return Boolean is
     (for all I in Session_Index =>
        (for all J in Session_Index =>
           (if I /= J and then T.Entries (I).Active and then T.Entries (J).Active
            then T.Entries (I).Peer /= T.Entries (J).Peer)))
   with Ghost;

   function Contains_Peer (T : Session_Table; Peer : Endpoint) return Boolean is
     (for some I in Session_Index =>
        T.Entries (I).Active and then T.Entries (I).Peer = Peer)
   with Ghost;

   function Is_Valid_Table (T : Session_Table) return Boolean is
     ((for all I in Session_Index =>
         (if not T.Entries (I).Active then T.Entries (I) = Empty_Entry))
      and then Has_Unique_Peers (T)
      and then T.Count = Count_Active (T))
   with Ghost, Global => null;

   --  Abstract peer-to-session lookup predicate: Entry E is the unique active
   --  mapping for Peer in valid table T.
   function Maps_Peer_To
     (T    : Session_Table;
      Peer : Endpoint;
      E    : Session_Entry) return Boolean
   is
     (Contains_Peer (T, Peer)
      and then (for all I in Session_Index =>
                  (if T.Entries (I).Active and then T.Entries (I).Peer = Peer
                   then T.Entries (I) = E)))
   with Ghost, Global => null;

   procedure Initialize (T : out Session_Table) with
     Global  => null,
     Depends => (T => null),
     Post    => T.Count = 0
       and then Is_Valid_Table (T)
       and then (for all I in Session_Index => T.Entries (I) = Empty_Entry);

   --  Sound and complete peer lookup over Session_Table.
   procedure Find_Peer
     (T     : Session_Table;
      Peer  : Endpoint;
      Found : out Boolean;
      Idx   : out Session_Index)
   with
     Global         => null,
     Depends        => ((Found, Idx) => (T, Peer)),
     Post           => Found = Contains_Peer (T, Peer),
     Contract_Cases =>
       (Contains_Peer (T, Peer) =>
          Found
          and then T.Entries (Idx).Active
          and then T.Entries (Idx).Peer = Peer
          and then (for all J in 1 .. Idx - 1 =>
                      not (T.Entries (J).Active and then T.Entries (J).Peer = Peer)),
        others =>
          not Found
          and then Idx = Session_Index'First);

   procedure Upsert_Peer
     (T      : in out Session_Table;
      Peer   : Endpoint;
      Idx    : out Session_Index;
      Status : out Status_Code)
   with
     Global         => null,
     Depends        => ((T, Idx, Status) => (T, Peer)),
     Pre            => Is_Valid_Table (T),
     Post           => Is_Valid_Table (T),
     Contract_Cases =>
       (Contains_Peer (T, Peer) =>
          Status = Ok
          and then T = T'Old
          and then T.Entries (Idx).Active
          and then T.Entries (Idx).Peer = Peer,
        not Contains_Peer (T, Peer) and then T.Count < Max_Sessions =>
          Status = Ok
          and then not T'Old.Entries (Idx).Active
          and then T.Count = T'Old.Count + 1
          and then T.Entries (Idx) =
            (Active     => True,
             Peer       => Peer,
             State      => Active_UDP,
             Packets_Rx => 0,
             Packets_Tx => 0,
             Bytes_Rx   => 0,
             Bytes_Tx   => 0)
          and then (for all J in 1 .. Idx - 1 => T'Old.Entries (J).Active)
          and then (for all J in Session_Index =>
                      (if J /= Idx then T.Entries (J) = T'Old.Entries (J))),
        others =>
          Status = Table_Full
          and then Idx = Session_Index'First
          and then T = T'Old);

   procedure Record_Rx
     (T          : in out Session_Table;
      Idx        : Session_Index;
      Byte_Count : Datagram_Length)
   with
     Global  => null,
     Depends => (T => (T, Idx, Byte_Count)),
     Pre     => Is_Valid_Table (T) and then T.Entries (Idx).Active,
     Post    => Is_Valid_Table (T)
       and then T.Count = T'Old.Count
       and then T.Entries (Idx) =
         (T'Old.Entries (Idx) with delta
            Packets_Rx => Saturating_Add (T'Old.Entries (Idx).Packets_Rx, 1),
            Bytes_Rx   => Saturating_Add (T'Old.Entries (Idx).Bytes_Rx, U64 (Byte_Count)))
       and then (for all J in Session_Index =>
                   (if J /= Idx then T.Entries (J) = T'Old.Entries (J)));

   procedure Record_Tx
     (T          : in out Session_Table;
      Idx        : Session_Index;
      Byte_Count : Datagram_Length)
   with
     Global  => null,
     Depends => (T => (T, Idx, Byte_Count)),
     Pre     => Is_Valid_Table (T) and then T.Entries (Idx).Active,
     Post    => Is_Valid_Table (T)
       and then T.Count = T'Old.Count
       and then T.Entries (Idx) =
         (T'Old.Entries (Idx) with delta
            Packets_Tx => Saturating_Add (T'Old.Entries (Idx).Packets_Tx, 1),
            Bytes_Tx   => Saturating_Add (T'Old.Entries (Idx).Bytes_Tx, U64 (Byte_Count)))
       and then (for all J in Session_Index =>
                   (if J /= Idx then T.Entries (J) = T'Old.Entries (J)));

   procedure Remove_Peer
     (T      : in out Session_Table;
      Peer   : Endpoint;
      Status : out Status_Code)
   with
     Global         => null,
     Depends        => ((T, Status) => (T, Peer)),
     Pre            => Is_Valid_Table (T),
     Post           => Is_Valid_Table (T),
     Contract_Cases =>
       (Contains_Peer (T, Peer) =>
          Status = Ok
          and then not Contains_Peer (T, Peer)
          and then T.Count = T'Old.Count - 1
          and then (for all J in Session_Index =>
                      (if T'Old.Entries (J).Active and then T'Old.Entries (J).Peer = Peer
                       then T.Entries (J) = Empty_Entry
                       else T.Entries (J) = T'Old.Entries (J))),
        others =>
          Status = Peer_Not_Found
          and then T = T'Old);

end Sparquic.Session;
