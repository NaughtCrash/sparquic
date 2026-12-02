with Ada.Text_IO;
with Sparquic.Types;   use Sparquic.Types;
with Sparquic.Session; use Sparquic.Session;
with Test_Runner;      use Test_Runner;

package body Test_Session is

   procedure Run is
      T        : Session_Table;
      Idx1     : Session_Index;
      Idx2     : Session_Index;
      Found    : Boolean;
      Status   : Status_Code;
      Peer_V4  : constant Endpoint := (Addr => Loopback_V4_Addr, Port => 10001);
      Peer_V6  : constant Endpoint := (Addr => Loopback_V6_Addr, Port => 10001);
      Peer_Tmp : Endpoint;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.Session ===");

      --  1. Initial table is empty
      Initialize (T);
      Find_Peer (T, Peer_V4, Found, Idx1);
      Check ("Initialize sets Count = 0 and peer not found", T.Count = 0 and then not Found);

      --  2. Insert IPv4 + IPv6 peers (same port, different address families)
      Upsert_Peer (T, Peer_V4, Idx1, Status);
      Check ("Upsert IPv4 peer succeeds", Status = Ok and then T.Count = 1);

      Upsert_Peer (T, Peer_V6, Idx2, Status);
      Check ("Upsert IPv6 peer with same port creates distinct slot",
             Status = Ok and then T.Count = 2 and then Idx2 /= Idx1);

      --  3. Idempotent duplicate upsert
      Upsert_Peer (T, Peer_V4, Idx2, Status);
      Check ("Duplicate upsert returns same index without growing Count",
             Status = Ok and then Idx2 = Idx1 and then T.Count = 2);

      --  4. Record_Rx and Record_Tx counters + saturating arithmetic
      Record_Rx (T, Idx1, 100);
      Record_Tx (T, Idx1, 250);
      Check ("Record_Rx / Record_Tx update counters accurately",
             T.Entries (Idx1).Packets_Rx = 1
             and then T.Entries (Idx1).Bytes_Rx = 100
             and then T.Entries (Idx1).Packets_Tx = 1
             and then T.Entries (Idx1).Bytes_Tx = 250);

      Check ("Saturating_Add clamps at U64'Last without overflow",
             Saturating_Add (U64'Last - 5, 10) = U64'Last);

      --  5. Fill table to Max_Sessions (64) and verify Table_Full on 65th
      Initialize (T);
      declare
         All_Inserted : Boolean := True;
      begin
         for I in 1 .. Max_Sessions loop
            Peer_Tmp := (Addr => Loopback_V4_Addr, Port => Port_Number (20000 + I));
            Upsert_Peer (T, Peer_Tmp, Idx1, Status);
            if Status /= Ok then
               All_Inserted := False;
            end if;
         end loop;
         Check ("Insert Max_Sessions (64) distinct peers succeeds",
                All_Inserted and then T.Count = Max_Sessions);
      end;

      Peer_Tmp := (Addr => Loopback_V6_Addr, Port => 30000);
      Upsert_Peer (T, Peer_Tmp, Idx1, Status);
      Check ("65th peer returns Table_Full and preserves Count = 64",
             Status = Table_Full and then T.Count = Max_Sessions);

      --  6. Remove_Peer + missing peer + slot reuse
      Peer_Tmp := (Addr => Loopback_V4_Addr, Port => 20010);
      Remove_Peer (T, Peer_Tmp, Status);
      Check ("Remove existing peer succeeds and decrements Count",
             Status = Ok and then T.Count = Max_Sessions - 1);

      Remove_Peer (T, Peer_Tmp, Status);
      Check ("Remove already-removed peer returns Peer_Not_Found",
             Status = Peer_Not_Found and then T.Count = Max_Sessions - 1);

      Peer_Tmp := (Addr => Loopback_V6_Addr, Port => 30000);
      Upsert_Peer (T, Peer_Tmp, Idx1, Status);
      Check ("Freed slot can be reused by a new IPv6 peer",
             Status = Ok and then T.Count = Max_Sessions and then T.Entries (Idx1).Peer = Peer_Tmp);
   end Run;

end Test_Session;
