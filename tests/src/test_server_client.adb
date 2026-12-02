with Ada.Text_IO;
with Sparquic.Types;   use Sparquic.Types;
with Sparquic.Session; use Sparquic.Session;
with Sparquic.Server;  use Sparquic.Server;
with Sparquic.Client;  use Sparquic.Client;
with Test_Runner;      use Test_Runner;

package body Test_Server_Client is

   procedure Run is
      Srv          : Server_Context;
      Cli          : Client_Context;
      Peer_V4      : constant Endpoint := (Addr => Loopback_V4_Addr, Port => 40001);
      Peer_V6      : constant Endpoint := (Addr => Loopback_V6_Addr, Port => 40002);
      Server_V4    : constant Endpoint := (Addr => Loopback_V4_Addr, Port => Default_Server_Port);
      Wrong_Peer   : constant Endpoint := (Addr => Loopback_V4_Addr, Port => 9999);
      Req          : Datagram;
      Reply        : Datagram;
      Expected     : Datagram;
      Should_Reply : Boolean;
      Valid        : Boolean;
      Status       : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.Types / Server / Client ===");

      --  1. QUIC Long Header detection (RFC 9000 Section 17.2)
      Req := Empty_Datagram;
      Check ("Empty datagram is not a QUIC long header", not Is_QUIC_Long_Header (Req));
      Req.Length := 1;
      Req.Data (1) := 16#C0#;
      Check ("0xC0 (Form=1, Fixed=1) detected as QUIC long header", Is_QUIC_Long_Header (Req));
      Req.Data (1) := 16#80#;
      Check ("0x80 (Form=1, Fixed=0) not a valid QUIC long header", not Is_QUIC_Long_Header (Req));
      Req.Data (1) := 16#40#;
      Check ("0x40 (Short header) not a QUIC long header", not Is_QUIC_Long_Header (Req));

      --  2. Server ignores empty datagrams without mutating state
      Initialize (Srv, Loopback_V4_Addr, Default_Server_Port);
      Handle_Datagram (Srv, Peer_V4, Empty_Datagram, Reply, Should_Reply, Status);
      Check ("Server ignores empty datagram",
             Status = Ok and then not Should_Reply and then Reply.Length = 0
             and then Srv.Total_Requests = 0 and then Srv.Sessions.Count = 0);

      --  3. Server handles PING, ECHO, and QUIT across IPv4 & IPv6 peers
      Build_Datagram ("PING", Req, Status);
      Handle_Datagram (Srv, Peer_V4, Req, Reply, Should_Reply, Status);
      Check ("Server PING -> PONG (Running stays True)",
             Status = Ok and then Should_Reply and then Matches_String (Reply, "PONG")
             and then Srv.Running);

      Build_Datagram ("SPARK", Req, Status);
      Handle_Datagram (Srv, Peer_V6, Req, Reply, Should_Reply, Status);
      Check ("Server ECHO from IPv6 peer -> 'ECHO: SPARK'",
             Status = Ok and then Should_Reply and then Matches_String (Reply, "ECHO: SPARK")
             and then Srv.Sessions.Count = 2);

      --  4. Max-size datagram (1500B) safely truncated on ECHO without overflow
      Req.Length := Max_Datagram_Size;
      for I in 1 .. Max_Datagram_Size loop
         Req.Data (I) := Byte (Character'Pos ('A'));
      end loop;
      Handle_Datagram (Srv, Peer_V4, Req, Reply, Should_Reply, Status);
      Check ("1500-byte payload safely truncated to 'ECHO: ' + 1494 bytes",
             Status = Ok and then Should_Reply and then Reply.Length = Max_Datagram_Size
             and then Reply.Data (1) = Byte (Character'Pos ('E'))
             and then Reply.Data (6) = Byte (Character'Pos (' '))
             and then Reply.Data (7) = Byte (Character'Pos ('A'))
             and then Reply.Data (Max_Datagram_Size) = Byte (Character'Pos ('A')));

      --  5. QUIT stops server cleanly
      Build_Datagram ("QUIT", Req, Status);
      Handle_Datagram (Srv, Peer_V6, Req, Reply, Should_Reply, Status);
      Check ("Server QUIT -> BYE and sets Running = False",
             Status = Ok and then Should_Reply and then Matches_String (Reply, "BYE")
             and then not Srv.Running);

      --  6. Server returns Table_Full when 65th distinct peer arrives
      Initialize (Srv, Loopback_V4_Addr, Default_Server_Port);
      Build_Datagram ("PING", Req, Status);
      for I in 1 .. Max_Sessions loop
         Handle_Datagram
           (Srv,
            (Addr => Loopback_V4_Addr, Port => Port_Number (31000 + I)),
            Req, Reply, Should_Reply, Status);
      end loop;
      Handle_Datagram (Srv, Peer_V6, Req, Reply, Should_Reply, Status);
      Check ("Server returns Table_Full on 65th distinct peer",
             Status = Table_Full and then not Should_Reply and then Reply.Length = 0);

      --  7. Client Build_Datagram oversized string (> 1500 chars) -> Buffer_Too_Small
      declare
         Too_Big : constant String (1 .. Max_Datagram_Size + 1) := [others => 'X'];
      begin
         Build_Datagram (Too_Big, Req, Status);
         Check ("Client Build_Datagram rejects 1501-byte string with Buffer_Too_Small",
                Status = Buffer_Too_Small and then Req.Length = 0);
      end;

      --  8. Client Validate_Reply: valid, wrong payload, and mismatched peer
      Initialize (Cli, Loopback_V4_Addr, Default_Server_Port);
      Build_Datagram ("PONG", Expected, Status);
      Build_Datagram ("PONG", Reply, Status);
      Validate_Reply (Cli, Server_V4, Reply, Expected, Valid);
      Check ("Client Validate_Reply accepts matching peer and payload",
             Valid and then Cli.Packets_Received = 1 and then Cli.Mismatched_Peers = 0);

      Build_Datagram ("NOPE", Reply, Status);
      Validate_Reply (Cli, Server_V4, Reply, Expected, Valid);
      Check ("Client Validate_Reply rejects wrong payload from expected peer",
             not Valid and then Cli.Packets_Received = 2 and then Cli.Mismatched_Peers = 0);

      Build_Datagram ("PONG", Reply, Status);
      Validate_Reply (Cli, Wrong_Peer, Reply, Expected, Valid);
      Check ("Client Validate_Reply rejects reply from mismatched peer",
             not Valid and then Cli.Packets_Received = 2 and then Cli.Mismatched_Peers = 1);
   end Run;

end Test_Server_Client;
