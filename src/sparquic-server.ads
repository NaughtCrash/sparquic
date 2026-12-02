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
   with Ghost;

   procedure Initialize
     (Ctx         : out Server_Context;
      Listen_Addr : IP_Address;
      Listen_Port : Port_Number)
   with
     Post => Is_Valid (Ctx)
       and then Ctx.Running
       and then Ctx.Listen_Endpoint = (Addr => Listen_Addr, Port => Listen_Port)
       and then Ctx.Sessions.Count = 0
       and then Ctx.Total_Requests = 0
       and then Ctx.Total_Replies = 0;

   --  Platinum Contract_Cases: complete behavioral specification of UDP server protocol.
   --    1. Empty datagram         -> ignored, state unchanged
   --    2. New peer & table full  -> Table_Full, state unchanged
   --    3. "PING"                 -> replies "PONG", Running unchanged, counters +1
   --    4. "QUIT"                 -> replies "BYE", Running := False, counters +1
   --    5. Any other payload      -> replies "ECHO: " & Request (bounded), Running unchanged
   procedure Handle_Datagram
     (Ctx          : in out Server_Context;
      Peer         : Endpoint;
      Request      : Datagram;
      Reply        : out Datagram;
      Should_Reply : out Boolean;
      Status       : out Status_Code)
   with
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
          and then Ctx.Running = Ctx'Old.Running
          and then Contains_Peer (Ctx.Sessions, Peer)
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
          and then not Ctx.Running
          and then Contains_Peer (Ctx.Sessions, Peer)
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
          and then Ctx.Running = Ctx'Old.Running
          and then Contains_Peer (Ctx.Sessions, Peer)
          and then Ctx.Total_Requests = Saturating_Add (Ctx'Old.Total_Requests, 1)
          and then Ctx.Total_Replies  = Saturating_Add (Ctx'Old.Total_Replies, 1));

end Sparquic.Server;
