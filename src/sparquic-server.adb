pragma SPARK_Mode (On);

package body Sparquic.Server is

   function Matches_Tag (D : Datagram; Tag : String) return Boolean with
     Pre  => Tag'Length <= Max_Datagram_Size,
     Post => Matches_Tag'Result = Matches_String (D, Tag)
   is
   begin
      if D.Length /= Tag'Length then
         return False;
      end if;

      for I in 0 .. Tag'Length - 1 loop
         pragma Loop_Invariant
           (for all J in 0 .. I - 1 =>
              D.Data (1 + J) = Byte (Character'Pos (Tag (Tag'First + J))));
         if D.Data (1 + I) /= Byte (Character'Pos (Tag (Tag'First + I))) then
            return False;
         end if;
      end loop;

      return True;
   end Matches_Tag;

   procedure Set_Literal (D : out Datagram; Text : String) with
     Pre  => Text'Length <= Max_Datagram_Size,
     Post => D.Length = Text'Length
       and then (for all I in 0 .. Text'Length - 1 =>
                   D.Data (1 + I) = Byte (Character'Pos (Text (Text'First + I))))
       and then Has_Zero_Unused_Tail (D)
   is
   begin
      D := Empty_Datagram;
      D.Length := Text'Length;
      for I in 0 .. Text'Length - 1 loop
         D.Data (1 + I) := Byte (Character'Pos (Text (Text'First + I)));
         pragma Loop_Invariant (D.Length = Text'Length);
         pragma Loop_Invariant
           (for all J in 0 .. I =>
              D.Data (1 + J) = Byte (Character'Pos (Text (Text'First + J))));
         pragma Loop_Invariant
           (for all J in D.Length + 1 .. Max_Datagram_Size => D.Data (J) = 0);
      end loop;
   end Set_Literal;

   procedure Initialize
     (Ctx         : out Server_Context;
      Listen_Addr : IP_Address;
      Listen_Port : Port_Number)
   is
   begin
      Initialize (Ctx.Sessions);
      Ctx.Listen_Endpoint := (Addr => Listen_Addr, Port => Listen_Port);
      Ctx.Total_Requests  := 0;
      Ctx.Total_Replies   := 0;
      Ctx.Running         := True;
   end Initialize;

   procedure Handle_Datagram
     (Ctx          : in out Server_Context;
      Peer         : Endpoint;
      Request      : Datagram;
      Reply        : out Datagram;
      Should_Reply : out Boolean;
      Status       : out Status_Code)
   is
      Copy_Len     : Natural;
      Sess_Idx     : Session_Index;
      Old_Sessions : constant Session_Table := Ctx.Sessions with Ghost;
   begin
      Reply        := Empty_Datagram;
      Should_Reply := False;

      if Request.Length = 0 then
         Status := Ok;
         return;
      end if;

      Upsert_Peer (Ctx.Sessions, Peer, Sess_Idx, Status);
      if Status /= Ok then
         return;
      end if;

      Record_Rx (Ctx.Sessions, Sess_Idx, Request.Length);
      Ctx.Total_Requests := Saturating_Add (Ctx.Total_Requests, 1);

      --  Future QUIC extension point:
      --  if Is_QUIC_Long_Header (Request) and then Request.Length >= Min_QUIC_Initial_Size then
      --     dispatch to QUIC Initial handshake handler
      --  end if;

      if Matches_Tag (Request, Ping_Tag) then
         Set_Literal (Reply, Pong_Tag);
         Should_Reply := True;
      elsif Matches_Tag (Request, Quit_Tag) then
         Set_Literal (Reply, Bye_Tag);
         Should_Reply := True;
         Ctx.Running  := False;
      else
         Copy_Len := Natural'Min (Request.Length, Max_Datagram_Size - Echo_Prefix_Len);
         Reply.Length := Echo_Prefix_Len + Copy_Len;

         for I in 0 .. Echo_Prefix_Len - 1 loop
            pragma Loop_Invariant (Reply.Length = Echo_Prefix_Len + Copy_Len);
            pragma Loop_Invariant
              (for all J in 0 .. I - 1 =>
                 Reply.Data (1 + J) =
                   Byte (Character'Pos (Echo_Prefix (Echo_Prefix'First + J))));
            pragma Loop_Invariant
              (for all J in Reply.Length + 1 .. Max_Datagram_Size =>
                 Reply.Data (J) = 0);
            Reply.Data (1 + I) := Byte (Character'Pos (Echo_Prefix (Echo_Prefix'First + I)));
         end loop;

         for I in 0 .. Copy_Len - 1 loop
            pragma Loop_Invariant (Reply.Length = Echo_Prefix_Len + Copy_Len);
            pragma Loop_Invariant
              (for all J in 0 .. Echo_Prefix_Len - 1 =>
                 Reply.Data (1 + J) =
                   Byte (Character'Pos (Echo_Prefix (Echo_Prefix'First + J))));
            pragma Loop_Invariant
              (for all J in 0 .. I - 1 =>
                 Reply.Data (Echo_Prefix_Len + 1 + J) = Request.Data (1 + J));
            pragma Loop_Invariant
              (for all J in Reply.Length + 1 .. Max_Datagram_Size =>
                 Reply.Data (J) = 0);
            Reply.Data (Echo_Prefix_Len + 1 + I) := Request.Data (1 + I);
         end loop;

         Should_Reply := True;
      end if;

      if Should_Reply then
         Record_Tx (Ctx.Sessions, Sess_Idx, Reply.Length);
         Ctx.Total_Replies := Saturating_Add (Ctx.Total_Replies, 1);
         pragma Assert
           (for all J in Session_Index =>
              (if J /= Sess_Idx then Ctx.Sessions.Entries (J) = Old_Sessions.Entries (J)));
         pragma Assert
           (if Contains_Peer (Old_Sessions, Peer) then
              Ctx.Sessions.Entries (Sess_Idx) =
                Spec_Updated_Session
                  (True, Old_Sessions.Entries (Sess_Idx), Peer, Request.Length, Reply.Length)
            else
              not Old_Sessions.Entries (Sess_Idx).Active
              and then Ctx.Sessions.Entries (Sess_Idx) =
                Spec_Updated_Session
                  (False, Empty_Entry, Peer, Request.Length, Reply.Length));
      end if;

      Status := Ok;
   end Handle_Datagram;

end Sparquic.Server;
