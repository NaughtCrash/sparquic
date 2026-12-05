pragma SPARK_Mode (On);

with Sparquic.Types; use Sparquic.Types;

--  Pure RFC 9000 / RFC 9001 / RFC 9002 / RFC 9369 Protocol Specification Constants,
--  Invariant Bounds, Wire IDs, Error Codes, and Formal Validation Predicates.
--  Strictly separated from deployment/server-level tunables in Sparquic.App_Config.
package Sparquic.Protocol_Config is

   --  =========================================================================
   --  1. Protocol Versions (RFC 9000 Section 15 & RFC 9369 Section 3)
   --  =========================================================================
   Protocol_Version_1 : constant U32 := 16#0000_0001#; --  RFC 9000 §15
   Protocol_Version_2 : constant U32 := 16#6B33_43CF#; --  RFC 9369 §3.1

   function Is_Protocol_Version (Version : U32) return Boolean is
     (Version = Protocol_Version_1 or else Version = Protocol_Version_2)
   with
     Global => null;

   --  =========================================================================
   --  2. Variable-Length Integer Encoding (RFC 9000 Section 16)
   --  =========================================================================
   Protocol_VarInt_1B_Max : constant U64 := 63;                        --  2**6  - 1
   Protocol_VarInt_2B_Max : constant U64 := 16_383;                    --  2**14 - 1
   Protocol_VarInt_4B_Max : constant U64 := 1_073_741_823;             --  2**30 - 1
   Protocol_VarInt_Max    : constant U64 := 4_611_686_018_427_387_903; --  2**62 - 1

   --  =========================================================================
   --  3. Packet Headers, Connection IDs & Datagram Limits (RFC 9000 §§8, 10, 14, 17)
   --  =========================================================================
   Protocol_Max_Packet_Number         : constant U64 := Protocol_VarInt_Max;
   Protocol_Min_PN_Length             : constant     := 1;
   Protocol_Max_PN_Length             : constant     := 4;

   Protocol_Max_CID_Length            : constant     := 20;   --  Section 17.2
   Protocol_Min_Client_DCID_Len       : constant     := 8;    --  Section 7.2
   Protocol_Min_Initial_Datagram_Size : constant     := 1200; --  Section 14.1
   Protocol_Min_UDP_Payload_Size      : constant U64 := 1200; --  Section 18.2
   Protocol_Max_UDP_Payload_Size      : constant U64 := 65_527;

   Protocol_Reset_Token_Len           : constant     := 16;   --  Section 10.3
   Protocol_Min_Stateless_Reset_Size  : constant     := 21;   --  Section 10.3
   Protocol_Amplification_Factor      : constant U64 := 3;    --  Section 8.1

   --  =========================================================================
   --  4. Streams & Cumulative Stream ID Bounds (RFC 9000 §§2.1, 4.6)
   --  =========================================================================
   --  If max_streams > 2**60, (max_streams * 4 + first_id) exceeds 2**62 - 1!
   Protocol_Max_Streams   : constant U64 := 1_152_921_504_606_846_976; --  2**60
   Protocol_Max_Stream_ID : constant U64 := Protocol_VarInt_Max;       --  2**62 - 1

   Stream_Type_Client_Bidi : constant U64 := 0;
   Stream_Type_Server_Bidi : constant U64 := 1;
   Stream_Type_Client_Uni  : constant U64 := 2;
   Stream_Type_Server_Uni  : constant U64 := 3;

   function Is_Valid_Stream_Type (First_ID : U64) return Boolean is
     (First_ID <= Stream_Type_Server_Uni)
   with
     Global => null;

   function Is_Valid_Protocol_Max_Streams (Count : U64) return Boolean is
     (Count <= Protocol_Max_Streams)
   with
     Global => null;

   function Stream_Sequence_Index (Stream_ID : U64) return U64 is
     (Stream_ID / 4)
   with
     Global => null,
     Pre    => Stream_ID <= Protocol_Max_Stream_ID,
     Post   => Stream_Sequence_Index'Result < Protocol_Max_Streams;

   function Max_Inclusive_Stream_ID
     (Count    : U64;
      First_ID : U64) return U64
   is
     ((Count - 1) * 4 + First_ID)
   with
     Global => null,
     Pre    => Count >= 1
       and then Count <= Protocol_Max_Streams
       and then First_ID <= Stream_Type_Server_Uni,
     Post   => Max_Inclusive_Stream_ID'Result <= Protocol_Max_Stream_ID
       and then Max_Inclusive_Stream_ID'Result >= First_ID
       and then Max_Inclusive_Stream_ID'Result mod 4 = First_ID
       and then Stream_Sequence_Index (Max_Inclusive_Stream_ID'Result) = Count - 1
       and then (if Count = Protocol_Max_Streams then
                   Max_Inclusive_Stream_ID'Result =
                     Protocol_Max_Stream_ID - (Stream_Type_Server_Uni - First_ID));

   function Can_Open_Stream_ID
     (Stream_ID           : U64;
      Max_Streams_Allowed : U64;
      First_ID            : U64) return Boolean
   is
     (Stream_ID <= Protocol_Max_Stream_ID
      and then Stream_ID mod 4 = First_ID
      and then Stream_ID < Max_Streams_Allowed * 4 + First_ID)
   with
     Global => null,
     Pre    => Max_Streams_Allowed <= Protocol_Max_Streams
       and then First_ID <= Stream_Type_Server_Uni,
     Post   => Can_Open_Stream_ID'Result =
       (Max_Streams_Allowed > 0
        and then Stream_ID <= Protocol_Max_Stream_ID
        and then Stream_ID mod 4 = First_ID
        and then Stream_Sequence_Index (Stream_ID) < Max_Streams_Allowed
        and then Stream_ID <= Max_Inclusive_Stream_ID (Max_Streams_Allowed, First_ID));

   --  =========================================================================
   --  5. Transport Parameter IDs, Defaults & Bounds (RFC 9000 Section 18.2)
   --  =========================================================================
   TP_Original_Destination_Connection_ID : constant U64 := 16#00#;
   TP_Max_Idle_Timeout                   : constant U64 := 16#01#;
   TP_Stateless_Reset_Token              : constant U64 := 16#02#;
   TP_Max_UDP_Payload_Size               : constant U64 := 16#03#;
   TP_Initial_Max_Data                   : constant U64 := 16#04#;
   TP_Initial_Max_Stream_Data_Bidi_Local : constant U64 := 16#05#;
   TP_Initial_Max_Stream_Data_Bidi_Rem   : constant U64 := 16#06#;
   TP_Initial_Max_Stream_Data_Uni        : constant U64 := 16#07#;
   TP_Initial_Max_Streams_Bidi           : constant U64 := 16#08#;
   TP_Initial_Max_Streams_Uni            : constant U64 := 16#09#;
   TP_Ack_Delay_Exponent                 : constant U64 := 16#0A#;
   TP_Max_Ack_Delay                      : constant U64 := 16#0B#;
   TP_Disable_Active_Migration           : constant U64 := 16#0C#;
   TP_Preferred_Address                  : constant U64 := 16#0D#;
   TP_Active_Connection_ID_Limit         : constant U64 := 16#0E#;
   TP_Initial_Source_Connection_ID       : constant U64 := 16#0F#;
   TP_Retry_Source_Connection_ID         : constant U64 := 16#10#;
   TP_Max_Datagram_Frame_Size            : constant U64 := 16#20#;   --  RFC 9221
   TP_Grease_QUIC_Bit                    : constant U64 := 16#2AB2#; --  RFC 9287

   Protocol_Default_Idle_Timeout_Ms      : constant U64 := 0;
   Protocol_Default_Max_UDP_Payload      : constant U64 := Protocol_Max_UDP_Payload_Size;
   Protocol_Default_Initial_Max_Data     : constant U64 := 0;
   Protocol_Default_Initial_Stream_Data  : constant U64 := 0;
   Protocol_Default_Initial_Max_Streams  : constant U64 := 0;
   Protocol_Min_Ack_Delay_Exponent       : constant U64 := 0;
   Protocol_Max_Ack_Delay_Exponent       : constant U64 := 20;
   Protocol_Default_Ack_Delay_Exponent   : constant U64 := 3;
   Protocol_Min_Max_Ack_Delay_Ms         : constant U64 := 0;
   Protocol_Max_Ack_Delay_Limit_Ms       : constant U64 := 16_383; --  2**14 - 1
   Protocol_Default_Max_Ack_Delay_Ms     : constant U64 := 25;
   Protocol_Min_Active_CID_Limit         : constant U64 := 2;
   Protocol_Default_Active_CID_Limit     : constant U64 := 2;

   function Is_Valid_Max_UDP_Payload_Size (Size : U64) return Boolean is
     (Size >= Protocol_Min_UDP_Payload_Size and then Size <= Protocol_VarInt_Max)
   with
     Global => null;

   function Is_Valid_Ack_Delay_Exponent (Exp : U64) return Boolean is
     (Exp <= Protocol_Max_Ack_Delay_Exponent)
   with
     Global => null;

   function Is_Valid_Max_Ack_Delay_Ms (Delay_Ms : U64) return Boolean is
     (Delay_Ms <= Protocol_Max_Ack_Delay_Limit_Ms)
   with
     Global => null;

   function Is_Valid_Active_CID_Limit (Lim : U64) return Boolean is
     (Lim >= Protocol_Min_Active_CID_Limit and then Lim <= Protocol_VarInt_Max)
   with
     Global => null;

   pragma Assert (Is_Valid_Max_UDP_Payload_Size (Protocol_Default_Max_UDP_Payload));
   pragma Assert (Is_Valid_Ack_Delay_Exponent (Protocol_Default_Ack_Delay_Exponent));
   pragma Assert (Is_Valid_Max_Ack_Delay_Ms (Protocol_Default_Max_Ack_Delay_Ms));
   pragma Assert (Is_Valid_Active_CID_Limit (Protocol_Default_Active_CID_Limit));
   pragma Assert (Protocol_VarInt_1B_Max < Protocol_VarInt_2B_Max
                  and then Protocol_VarInt_2B_Max < Protocol_VarInt_4B_Max
                  and then Protocol_VarInt_4B_Max < Protocol_VarInt_Max);

   --  =========================================================================
   --  6. Frame Types & Transport Error Codes (RFC 9000 Sections 19 & 20)
   --  =========================================================================
   Frame_Padding             : constant Byte := 16#00#;
   Frame_Ping                : constant Byte := 16#01#;
   Frame_Ack                 : constant Byte := 16#02#;
   Frame_Ack_ECN             : constant Byte := 16#03#;
   Frame_Reset_Stream        : constant Byte := 16#04#;
   Frame_Stop_Sending        : constant Byte := 16#05#;
   Frame_Crypto              : constant Byte := 16#06#;
   Frame_New_Token           : constant Byte := 16#07#;
   Frame_Stream_Mask         : constant Byte := 16#F8#;
   Frame_Stream_Base         : constant Byte := 16#08#;
   Frame_Max_Data            : constant Byte := 16#10#;
   Frame_Max_Stream_Data     : constant Byte := 16#11#;
   Frame_Max_Streams_Bidi    : constant Byte := 16#12#;
   Frame_Max_Streams_Uni     : constant Byte := 16#13#;
   Frame_Data_Blocked        : constant Byte := 16#14#;
   Frame_Stream_Data_Blocked : constant Byte := 16#15#;
   Frame_Streams_Blocked_Bi  : constant Byte := 16#16#;
   Frame_Streams_Blocked_Uni : constant Byte := 16#17#;
   Frame_New_CID             : constant Byte := 16#18#;
   Frame_Retire_CID          : constant Byte := 16#19#;
   Frame_Path_Challenge      : constant Byte := 16#1A#;
   Frame_Path_Response       : constant Byte := 16#1B#;
   Frame_Conn_Close_QUIC     : constant Byte := 16#1C#;
   Frame_Conn_Close_App      : constant Byte := 16#1D#;
   Frame_Handshake_Done      : constant Byte := 16#1E#;
   Frame_Datagram_No_Len     : constant Byte := 16#30#; --  RFC 9221
   Frame_Datagram_With_Len   : constant Byte := 16#31#; --  RFC 9221

   Err_No_Error                 : constant U64 := 16#00#;
   Err_Internal_Error           : constant U64 := 16#01#;
   Err_Connection_Refused       : constant U64 := 16#02#;
   Err_Flow_Control_Error       : constant U64 := 16#03#;
   Err_Stream_Limit_Error       : constant U64 := 16#04#;
   Err_Stream_State_Error       : constant U64 := 16#05#;
   Err_Final_Size_Error         : constant U64 := 16#06#;
   Err_Frame_Encoding_Error     : constant U64 := 16#07#;
   Err_Transport_Parameter_Error : constant U64 := 16#08#;
   Err_Connection_ID_Limit_Err  : constant U64 := 16#09#;
   Err_Protocol_Violation       : constant U64 := 16#0A#;
   Err_Invalid_Token            : constant U64 := 16#0B#;
   Err_Application_Error        : constant U64 := 16#0C#;
   Err_Crypto_Buffer_Exceeded   : constant U64 := 16#0D#;
   Err_Key_Update_Error         : constant U64 := 16#0E#;
   Err_AEAD_Limit_Reached       : constant U64 := 16#0F#;
   Err_No_Viable_Path           : constant U64 := 16#10#;
   Err_Crypto_Handshake_Failure : constant U64 := 16#0128#;
   Err_Crypto_Illegal_Parameter : constant U64 := 16#012F#;
   Err_Crypto_No_App_Protocol   : constant U64 := 16#0178#; --  TLS no_application_protocol

   --  =========================================================================
   --  7. Loss Detection & Congestion Control Protocol Constants (RFC 9002)
   --  =========================================================================
   Protocol_Initial_RTT_Ms         : constant U64 := 333; --  Section 6.2.2
   Protocol_Packet_Threshold       : constant U64 := 3;   --  Section 6.1.1
   Protocol_Time_Threshold_Num     : constant U64 := 9;   --  Section 6.1.2 (9/8 * max_rtt)
   Protocol_Time_Threshold_Den     : constant U64 := 8;
   Protocol_Granularity_Ms         : constant U64 := 1;   --  Section 6.1.2
   Protocol_Max_PTO_Shift          : constant     := 10;
   Protocol_Initial_Window_Packets : constant U64 := 10;  --  Section 7.2
   Protocol_Min_Window_Packets     : constant U64 := 2;   --  Section 7.2

   --  =========================================================================
   --  8. AEAD Confidentiality & Integrity Limits (RFC 9001 Section 6.6)
   --  =========================================================================
   Protocol_AES_GCM_Conf_Limit   : constant U64 := 8_388_608;             --  2**23
   Protocol_AES_GCM_Integ_Limit  : constant U64 := 4_503_599_627_370_496; --  2**52
   Protocol_ChaCha_Integ_Limit   : constant U64 := 68_719_476_736;        --  2**36

   pragma Assert (Protocol_AES_GCM_Conf_Limit < Protocol_AES_GCM_Integ_Limit);

end Sparquic.Protocol_Config;
