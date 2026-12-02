with Ada.Text_IO;
with Sparquic.Types;  use Sparquic.Types;
with Sparquic.Packet; use Sparquic.Packet;
with Test_Runner;     use Test_Runner;

package body Test_Packet is

   function To_Bytes (S : String) return Byte_Array is
      Res : Byte_Array (1 .. S'Length);
   begin
      for I in 0 .. S'Length - 1 loop
         Res (1 + I) := Byte (Character'Pos (S (S'First + I)));
      end loop;
      return Res;
   end To_Bytes;

   procedure Run is
      --  RFC 768 / RFC 8200 known-answer IPv4 & IPv6 addresses
      V4_A   : constant IP_Address := (Family => IPv4, V4 => [192, 0, 2, 1]);
      V4_B   : constant IP_Address := (Family => IPv4, V4 => [192, 0, 2, 2]);
      V4_10A : constant IP_Address := (Family => IPv4, V4 => [10, 0, 0, 1]);
      V4_10B : constant IP_Address := (Family => IPv4, V4 => [10, 0, 0, 2]);

      V6_Doc_1 : constant IP_Address :=
        (Family => IPv6,
         V6     => [16#20#, 16#01#, 16#0D#, 16#B8#, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
      V6_Doc_2 : constant IP_Address :=
        (Family => IPv6,
         V6     => [16#20#, 16#01#, 16#0D#, 16#B8#, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

      Pkt     : Datagram;
      Hdr     : UDP_Header;
      Pay_Off : Buffer_Index;
      Pay_Len : Datagram_Length;
      Status  : Status_Code;
   begin
      Ada.Text_IO.Put_Line ("=== Suite: Sparquic.Packet ===");

      --  1. RFC 768 IPv4 known-answer: even payload ("TEST") => 0xAF5F
      Encode_UDP_Packet (V4_A, V4_B, 5000, 4433, To_Bytes ("TEST"), Pkt, Status);
      Verify_UDP_Packet (V4_A, V4_B, Pkt, Hdr, Pay_Off, Pay_Len, Status);
      Check
        ("RFC 768 IPv4 even payload checksum == 0xAF5F",
         Status = Ok and then Hdr.Checksum = 16#AF5F# and then Pay_Len = 4);

      --  2. RFC 768 IPv4 known-answer: odd payload ("Hello") => 0x048C
      Encode_UDP_Packet
        (Loopback_V4_Addr, Loopback_V4_Addr, 51234, 4433, To_Bytes ("Hello"), Pkt, Status);
      Verify_UDP_Packet (Loopback_V4_Addr, Loopback_V4_Addr, Pkt, Hdr, Pay_Off, Pay_Len, Status);
      Check
        ("RFC 768 IPv4 odd payload checksum == 0x048C",
         Status = Ok and then Hdr.Checksum = 16#048C# and then Pay_Len = 5);

      --  3. RFC 768 IPv4 known-answer: empty payload => 0xD5B8
      Encode_UDP_Packet (V4_10A, V4_10B, 1234, 4433, To_Bytes (""), Pkt, Status);
      Verify_UDP_Packet (V4_10A, V4_10B, Pkt, Hdr, Pay_Off, Pay_Len, Status);
      Check
        ("RFC 768 IPv4 empty payload checksum == 0xD5B8",
         Status = Ok and then Hdr.Checksum = 16#D5B8# and then Pay_Len = 0);

      --  4. RFC 8200 IPv6 known-answer: even payload ("QUIC") => 0xE4EF
      Encode_UDP_Packet (V6_Doc_1, V6_Doc_2, 5000, 4433, To_Bytes ("QUIC"), Pkt, Status);
      Verify_UDP_Packet (V6_Doc_1, V6_Doc_2, Pkt, Hdr, Pay_Off, Pay_Len, Status);
      Check
        ("RFC 8200 IPv6 even payload checksum == 0xE4EF",
         Status = Ok and then Hdr.Checksum = 16#E4EF# and then Pay_Len = 4);

      --  5. RFC 8200 IPv6 known-answer: odd payload ("Hello") => 0x028C
      Encode_UDP_Packet
        (Loopback_V6_Addr, Loopback_V6_Addr, 51235, 4433, To_Bytes ("Hello"), Pkt, Status);
      Verify_UDP_Packet (Loopback_V6_Addr, Loopback_V6_Addr, Pkt, Hdr, Pay_Off, Pay_Len, Status);
      Check
        ("RFC 8200 IPv6 odd payload checksum == 0x028C",
         Status = Ok and then Hdr.Checksum = 16#028C# and then Pay_Len = 5);

      --  6. RFC 8200 IPv6 known-answer: empty payload => 0xDD3A
      Encode_UDP_Packet
        (Loopback_V6_Addr, Loopback_V6_Addr, 4433, 4433, To_Bytes (""), Pkt, Status);
      Verify_UDP_Packet (Loopback_V6_Addr, Loopback_V6_Addr, Pkt, Hdr, Pay_Off, Pay_Len, Status);
      Check
        ("RFC 8200 IPv6 empty payload checksum == 0xDD3A",
         Status = Ok and then Hdr.Checksum = 16#DD3A# and then Pay_Len = 0);

      --  7. Corrupted payload byte must fail checksum verification (IPv4 & IPv6)
      Encode_UDP_Packet (V4_A, V4_B, 5000, 4433, To_Bytes ("TEST"), Pkt, Status);
      Pkt.Data (9) := Pkt.Data (9) xor 16#01#;
      Verify_UDP_Packet (V4_A, V4_B, Pkt, Hdr, Pay_Off, Pay_Len, Status);
      Check ("IPv4 corrupted payload rejected as Invalid_Checksum", Status = Invalid_Checksum);

      Encode_UDP_Packet (V6_Doc_1, V6_Doc_2, 5000, 4433, To_Bytes ("QUIC"), Pkt, Status);
      Pkt.Data (10) := Pkt.Data (10) xor 16#80#;
      Verify_UDP_Packet (V6_Doc_1, V6_Doc_2, Pkt, Hdr, Pay_Off, Pay_Len, Status);
      Check ("IPv6 corrupted payload rejected as Invalid_Checksum", Status = Invalid_Checksum);

      --  8. Zero checksum: allowed on IPv4 (RFC 768), rejected on IPv6 (RFC 8200 Section 8.1)
      Encode_UDP_Packet (V4_A, V4_B, 5000, 4433, To_Bytes ("TEST"), Pkt, Status);
      Pkt.Data (7) := 0;
      Pkt.Data (8) := 0;
      Verify_UDP_Packet (V4_A, V4_B, Pkt, Hdr, Pay_Off, Pay_Len, Status);
      Check ("RFC 768 IPv4 zero checksum accepted", Status = Ok and then Hdr.Checksum = 0);

      Encode_UDP_Packet (V6_Doc_1, V6_Doc_2, 5000, 4433, To_Bytes ("QUIC"), Pkt, Status);
      Pkt.Data (7) := 0;
      Pkt.Data (8) := 0;
      Verify_UDP_Packet (V6_Doc_1, V6_Doc_2, Pkt, Hdr, Pay_Off, Pay_Len, Status);
      Check ("RFC 8200 IPv6 zero checksum rejected", Status = Invalid_Checksum);

      --  9. Truncated header (< 8 bytes) -> Invalid_Header
      Pkt := Empty_Datagram;
      Pkt.Length := 7;
      Decode_UDP_Header (Pkt, Hdr, Status);
      Check ("Truncated 7-byte datagram rejected as Invalid_Header", Status = Invalid_Header);

      --  10. Invalid UDP length (< 8 or > Packet.Length) -> Invalid_Length
      Encode_UDP_Packet (V4_A, V4_B, 5000, 4433, To_Bytes ("TEST"), Pkt, Status);
      Pkt.Data (5) := 0;
      Pkt.Data (6) := 4;  --  Length 4 < UDP_Header_Size (8)
      Decode_UDP_Header (Pkt, Hdr, Status);
      Check ("UDP header length < 8 rejected as Invalid_Length", Status = Invalid_Length);

      Pkt.Data (5) := 0;
      Pkt.Data (6) := 99; --  Length 99 > Packet.Length (12)
      Decode_UDP_Header (Pkt, Hdr, Status);
      Check ("UDP header length > datagram length rejected as Invalid_Length", Status = Invalid_Length);

      --  11. Max-size UDP payload (1492 bytes) round-trip
      declare
         Max_Payload : Byte_Array (1 .. Max_UDP_Payload_Size);
         Bytes_Match : Boolean := True;
      begin
         for I in Max_Payload'Range loop
            Max_Payload (I) := Byte (I mod 256);
         end loop;
         Encode_UDP_Packet (V6_Doc_1, V6_Doc_2, 12345, 4433, Max_Payload, Pkt, Status);
         Verify_UDP_Packet (V6_Doc_1, V6_Doc_2, Pkt, Hdr, Pay_Off, Pay_Len, Status);
         for I in 0 .. Max_UDP_Payload_Size - 1 loop
            if Pkt.Data (Pay_Off + I) /= Max_Payload (1 + I) then
               Bytes_Match := False;
            end if;
         end loop;
         Check
           ("Max-size 1492-byte IPv6 UDP payload round-trip",
            Status = Ok and then Pay_Len = Max_UDP_Payload_Size and then Bytes_Match);
      end;
   end Run;

end Test_Packet;
