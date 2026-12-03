pragma SPARK_Mode (On);

with Sparquic.Types;   use Sparquic.Types;
with Sparquic.Session; use Sparquic.Session;

package Sparquic.Server is
   Ping_Tag        : constant String := "PING";
   Pong_Tag        : constant String := "PONG";
   Quit_Tag        : constant String := "QUIT";
   Bye_Tag         : constant String := "BYE";
   Echo_Prefix     : constant String := "ECHO: ";
   Echo_Prefix_Len : constant Natural := Echo_Prefix'Length;

   type Server_Context is record
      Listen_Endpoint : Endpoint      := Null_Endpoint;
      Sessions        : Session_Table := (Entries => [others => Empty_Entry], Count => 0);
      Total_Requests  : U64           := 0;
      Total_Replies   : U64           := 0;
      Running         : Boolean       := False;
   end record;

   function Is_Valid (Ctx : Server_Context) return Boolean is
     (Is_Valid_Table (Ctx.Sessions))
   with Ghost, Global => null;

   --  Reference ghost model of per-peer session transition after an accepted
   --  UDP server request of length Req_Len producing a reply of length Rep_Len.
   function Spec_Updated_Session
     (Was_Present : Boolean;
      Old_Entry   : Session_Entry;
      Peer        : Endpoint;
      Req_Len     : Datagram_Length;
      Rep_Len     : Datagram_Length) return Session_Entry
   is
     (if Was_Present then
        (Old_Entry with delta
           Packets_Rx => Saturating_Add (Old_Entry.Packets_Rx, 1),
           Bytes_Rx   => Saturating_Add (Old_Entry.Bytes_Rx, U64 (Req_Len)),
           Packets_Tx => Saturating_Add (Old_Entry.Packets_Tx, 1),
           Bytes_Tx   => Saturating_Add (Old_Entry.Bytes_Tx, U64 (Rep_Len)))
      else
        (Active     => True,
         Peer       => Peer,
         State      => Active_UDP,
         Packets_Rx => 1,
         Packets_Tx => 1,
         Bytes_Rx   => U64 (Req_Len),
         Bytes_Tx   => U64 (Rep_Len)))
   with Ghost, Global => null;

   --  Complete session-table transition model: updates or inserts Peer's entry
   --  at the canonical slot while preserving every unrelated peer entry verbatim.
   function Spec_Sessions_Transition
     (Old_T   : Session_Table;
      New_T   : Session_Table;
      Peer    : Endpoint;
      Req_Len : Datagram_Length;
      Rep_Len : Datagram_Length) return Boolean
   is
     (Contains_Peer (New_T, Peer)
      and then
        (if Contains_Peer (Old_T, Peer) then
           New_T.Count = Old_T.Count
           and then
             (for all J in Session_Index =>
                (if Old_T.Entries (J).Active and then Old_T.Entries (J).Peer = Peer
                 then New_T.Entries (J) =
                        Spec_Updated_Session (True, Old_T.Entries (J), Peer, Req_Len, Rep_Len)
                 else New_T.Entries (J) = Old_T.Entries (J)))
         else
           New_T.Count = Old_T.Count + 1
           and then
             (for all J in Session_Index =>
                (if New_T.Entries (J).Active and then New_T.Entries (J).Peer = Peer
                 then not Old_T.Entries (J).Active
                      and then (for all K in 1 .. J - 1 => Old_T.Entries (K).Active)
                      and then New_T.Entries (J) =
                                 Spec_Updated_Session (False, Empty_Entry, Peer, Req_Len, Rep_Len)
                 else New_T.Entries (J) = Old_T.Entries (J)))))
   with Ghost, Global => null, Pre => Is_Valid_Table (Old_T);

   procedure Initialize
     (Ctx         : out Server_Context;
      Listen_Addr : IP_Address;
      Listen_Port : Port_Number)
   with
     Global  => null,
     Depends => (Ctx => (Listen_Addr, Listen_Port)),
     Post    => Is_Valid (Ctx)
       and then Ctx.Running
       and then Ctx.Listen_Endpoint = (Addr => Listen_Addr, Port => Listen_Port)
       and then Ctx.Sessions.Count = 0
       and then (for all I in Session_Index => Ctx.Sessions.Entries (I) = Empty_Entry)
       and then Ctx.Total_Requests = 0
       and then Ctx.Total_Replies = 0;

   --  Platinum Contract_Cases: complete behavioral specification of the standalone
   --  UDP text control/echo protocol (kept strictly separate from QUIC v1/v2 semantics).
   --    1. Empty datagram         -> ignored, Status = Ok, state unchanged
   --    2. New peer & table full  -> Table_Full, state unchanged
   --    3. "PING"                 -> replies "PONG", Running unchanged, session + counters updated
   --    4. "QUIT"                 -> replies "BYE", Running := False, session + counters updated
   --    5. Any other payload      -> replies "ECHO: " & Request (bounded), Running unchanged
   procedure Handle_Datagram
     (Ctx          : in out Server_Context;
      Peer         : Endpoint;
      Request      : Datagram;
      Reply        : out Datagram;
      Should_Reply : out Boolean;
      Status       : out Status_Code)
   with
     Global         => null,
     Depends        => ((Ctx, Reply, Should_Reply, Status) => (Ctx, Peer, Request)),
     Pre            => Is_Valid (Ctx),
     Post           => Is_Valid (Ctx)
       and then Ctx.Listen_Endpoint = Ctx'Old.Listen_Endpoint,
     Contract_Cases =>
       (Request.Length = 0 =>
          Status = Ok
          and then not Should_Reply
          and then Reply = Empty_Datagram
          and then Ctx = Ctx'Old,

        Request.Length > 0
          and then not Contains_Peer (Ctx.Sessions, Peer)
          and then Ctx.Sessions.Count = Max_Sessions =>
          Status = Table_Full
          and then not Should_Reply
          and then Reply = Empty_Datagram
          and then Ctx = Ctx'Old,

        Request.Length > 0
          and then (Contains_Peer (Ctx.Sessions, Peer)
                    or else Ctx.Sessions.Count < Max_Sessions)
          and then Matches_String (Request, Ping_Tag) =>
          Status = Ok
          and then Should_Reply
          and then Matches_String (Reply, Pong_Tag)
          and then Has_Zero_Unused_Tail (Reply)
          and then Ctx.Running = Ctx'Old.Running
          and then Spec_Sessions_Transition
                     (Ctx'Old.Sessions, Ctx.Sessions, Peer, Request.Length, Pong_Tag'Length)
          and then Ctx.Total_Requests = Saturating_Add (Ctx'Old.Total_Requests, 1)
          and then Ctx.Total_Replies  = Saturating_Add (Ctx'Old.Total_Replies, 1),

        Request.Length > 0
          and then (Contains_Peer (Ctx.Sessions, Peer)
                    or else Ctx.Sessions.Count < Max_Sessions)
          and then not Matches_String (Request, Ping_Tag)
          and then Matches_String (Request, Quit_Tag) =>
          Status = Ok
          and then Should_Reply
          and then Matches_String (Reply, Bye_Tag)
          and then Has_Zero_Unused_Tail (Reply)
          and then not Ctx.Running
          and then Spec_Sessions_Transition
                     (Ctx'Old.Sessions, Ctx.Sessions, Peer, Request.Length, Bye_Tag'Length)
          and then Ctx.Total_Requests = Saturating_Add (Ctx'Old.Total_Requests, 1)
          and then Ctx.Total_Replies  = Saturating_Add (Ctx'Old.Total_Replies, 1),

        others =>
          Status = Ok
          and then Should_Reply
          and then Reply.Length =
            Echo_Prefix_Len + Natural'Min (Request.Length, Max_Datagram_Size - Echo_Prefix_Len)
          and then (for all I in 0 .. Echo_Prefix_Len - 1 =>
                      Reply.Data (1 + I) =
                        Byte (Character'Pos (Echo_Prefix (Echo_Prefix'First + I))))
          and then (for all I in 0 .. Natural'Min (Request.Length, Max_Datagram_Size - Echo_Prefix_Len) - 1 =>
                      Reply.Data (Echo_Prefix_Len + 1 + I) = Request.Data (1 + I))
          and then Has_Zero_Unused_Tail (Reply)
          and then Ctx.Running = Ctx'Old.Running
          and then Spec_Sessions_Transition
                     (Ctx'Old.Sessions, Ctx.Sessions, Peer, Request.Length, Reply.Length)
          and then Ctx.Total_Requests = Saturating_Add (Ctx'Old.Total_Requests, 1)
          and then Ctx.Total_Replies  = Saturating_Add (Ctx'Old.Total_Replies, 1));

end Sparquic.Server;
