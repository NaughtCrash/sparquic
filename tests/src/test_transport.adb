with Ada.Text_IO;
with Sparquic.Types;     use Sparquic.Types;
with Sparquic.Client;    use Sparquic.Client;
with Sparquic.Transport; use Sparquic.Transport;
with Test_Runner;        use Test_Runner;

package body Test_Transport is

   procedure Run is
      V4_Port : constant Port_Number := 14433;
      V6_Port : constant Port_Number := 14434;
      V4_EP   : constant Endpoint := (Addr => Loopback_V4_Addr, Port => V4_Port);
      V6_EP   : constant Endpoint := (Addr => Loopback_V6_Addr, Port => V6_Port);
      Msg     : Datagram;
      Recv    : Datagram;
      From    : Endpoint;
      Status  : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.Transport (OS Socket Boundary) ===");

      Build_Datagram ("UDP_SOCKET_TEST", Msg, Status);

      --  1. Operations on a closed socket must return Closed
      Close;
      Send_To (V4_EP, Msg, Status);
      Check ("Send_To on closed socket returns Closed", Status = Closed);

      Receive_From (From, Recv, Timeout_Ms => 50, Status => Status);
      Check ("Receive_From on closed socket returns Closed",
             Status = Closed and then Recv.Length = 0);

      --  2. IPv4 loopback bind + timeout + send/receive self-loopback
      Bind (Loopback_V4_Addr, V4_Port, Status);
      Check ("IPv4 Bind on 127.0.0.1:14433 succeeds", Status = Ok);

      Receive_From (From, Recv, Timeout_Ms => 50, Status => Status);
      Check ("IPv4 Receive_From times out cleanly when idle",
             Status = Timeout and then Recv.Length = 0);

      Send_To (V4_EP, Msg, Status);
      Check ("IPv4 Send_To loopback succeeds", Status = Ok);

      Receive_From (From, Recv, Timeout_Ms => 500, Status => Status);
      Check ("IPv4 Receive_From recovers exact datagram and endpoint",
             Status = Ok
             and then From = V4_EP
             and then Datagrams_Equal (Recv, Msg));
      Close;

      --  3. IPv6 loopback bind + timeout + send/receive self-loopback
      Bind (Loopback_V6_Addr, V6_Port, Status);
      Check ("IPv6 Bind on [::1]:14434 succeeds", Status = Ok);

      Receive_From (From, Recv, Timeout_Ms => 50, Status => Status);
      Check ("IPv6 Receive_From times out cleanly when idle",
             Status = Timeout and then Recv.Length = 0);

      Send_To (V6_EP, Msg, Status);
      Check ("IPv6 Send_To loopback succeeds", Status = Ok);

      Receive_From (From, Recv, Timeout_Ms => 500, Status => Status);
      Check ("IPv6 Receive_From recovers exact datagram and endpoint",
             Status = Ok
             and then From = V6_EP
             and then Datagrams_Equal (Recv, Msg));
      Close;
   end Run;

end Test_Transport;
