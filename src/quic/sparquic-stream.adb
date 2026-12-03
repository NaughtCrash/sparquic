pragma SPARK_Mode (On);

with Sparquic.Frame;

package body Sparquic.Stream is

   function Is_Valid_Pool (Pool : Stream_Buf_Pool) return Boolean is
     ((for all K in 1 .. Pool.Tx_Small_High_Water =>
         Pool.Tx_Small_Bufs (K)'Initialized)
      and then
      (for all K in 1 .. Pool.Tx_Large_High_Water =>
         Pool.Tx_Large_Bufs (K)'Initialized)
      and then
      (for all K in 1 .. Pool.Rx_High_Water =>
         Pool.Rx_Bufs (K)'Initialized));

   function Peek_Rx_Byte
     (Pool : Stream_Buf_Pool;
      Slot : Rx_Pool_Idx;
      Pos  : Positive) return Byte
   is (if Slot <= Pool.Rx_High_Water then Pool.Rx_Bufs (Slot) (Pos) else 0);

   procedure Init_Pool (Pool : out Stream_Buf_Pool) is
   begin
      Pool.Tx_Small_Used       := [others => False];
      Pool.Tx_Large_Used       := [others => False];
      Pool.Rx_Used             := [others => False];
      Pool.Tx_Small_Used_Count := 0;
      Pool.Tx_Large_Used_Count := 0;
      Pool.Tx_Small_High_Water := 0;
      Pool.Tx_Large_High_Water := 0;
      Pool.Rx_High_Water       := 0;
      Pool.Tx_Small_Hint       := 0;
   end Init_Pool;

   procedure Alloc_Tx_Small_Slot
     (Pool  : in out Stream_Buf_Pool;
      Slot  : out Tx_Pool_Slot;
      Found : out Boolean)
   with
     Pre  => Is_Valid_Pool (Pool),
     Post => Is_Valid_Pool (Pool)
       and then Pool.Rx_High_Water = Pool.Rx_High_Water'Old
       and then (if Found then
                   Is_Small_Tx_Slot (Slot)
                   and then Slot <= Pool.Tx_Small_High_Water
                 else Slot = 0)
   is
      Hint : constant Natural := Pool.Tx_Small_Hint;
      I    : Tx_Small_Idx;
   begin
      Slot  := 0;
      Found := False;
      if Pool.Tx_Small_Used_Count < Pool.Tx_Small_High_Water then
         for Step in 0 .. Pool.Tx_Small_High_Water - 1 loop
            pragma Loop_Invariant
              (not Found
               and then Slot = 0
               and then Is_Valid_Pool (Pool)
               and then Pool.Rx_High_Water = Pool.Rx_High_Water'Loop_Entry);
            I := Tx_Small_Idx (1 + ((Hint + Step) mod Pool.Tx_Small_High_Water));
            if not Pool.Tx_Small_Used (I) then
               Pool.Tx_Small_Used (I) := True;
               Pool.Tx_Small_Used_Count := Pool.Tx_Small_Used_Count + 1;
               Pool.Tx_Small_Hint := Natural (I) mod Max_Tx_Small_Bufs;
               Slot  := I;
               Found := True;
               return;
            end if;
         end loop;
      end if;
      if Pool.Tx_Small_High_Water < Max_Tx_Small_Bufs then
         Pool.Tx_Small_High_Water := Pool.Tx_Small_High_Water + 1;
         I := Pool.Tx_Small_High_Water;
         Pool.Tx_Small_Bufs (I) := [others => 0];
         Pool.Tx_Small_Used (I) := True;
         if Pool.Tx_Small_Used_Count < Pool.Tx_Small_High_Water then
            Pool.Tx_Small_Used_Count := Pool.Tx_Small_Used_Count + 1;
         end if;
         Pool.Tx_Small_Hint := Natural (I) mod Max_Tx_Small_Bufs;
         Slot  := I;
         Found := True;
      end if;
   end Alloc_Tx_Small_Slot;

   procedure Alloc_Tx_Large_Slot
     (Pool  : in out Stream_Buf_Pool;
      Slot  : out Tx_Pool_Slot;
      Found : out Boolean)
   with
     Pre  => Is_Valid_Pool (Pool),
     Post => Is_Valid_Pool (Pool)
       and then Pool.Tx_Small_High_Water = Pool.Tx_Small_High_Water'Old
       and then Pool.Rx_High_Water = Pool.Rx_High_Water'Old
       and then Pool.Tx_Large_High_Water >= Pool.Tx_Large_High_Water'Old
       and then (if Found then
                   Is_Large_Tx_Slot (Slot)
                   and then Slot - Max_Tx_Small_Bufs <= Pool.Tx_Large_High_Water
                 else Slot = 0)
   is
      I : Tx_Large_Idx;
   begin
      Slot := 0;
      Found := False;
      if Pool.Tx_Large_Used_Count < Pool.Tx_Large_High_Water then
         for L in 1 .. Pool.Tx_Large_High_Water loop
            pragma Loop_Invariant
              (not Found
               and then Slot = 0
               and then Is_Valid_Pool (Pool)
               and then Pool.Rx_High_Water = Pool.Rx_High_Water'Loop_Entry);
            I := Tx_Large_Idx (L);
            if not Pool.Tx_Large_Used (I) then
               Pool.Tx_Large_Used (I) := True;
               Pool.Tx_Large_Used_Count := Pool.Tx_Large_Used_Count + 1;
               Slot := Max_Tx_Small_Bufs + I;
               Found := True;
               return;
            end if;
         end loop;
      end if;
      if Pool.Tx_Large_High_Water < Max_Tx_Large_Bufs then
         Pool.Tx_Large_High_Water := Pool.Tx_Large_High_Water + 1;
         I := Pool.Tx_Large_High_Water;
         Pool.Tx_Large_Bufs (I) := [others => 0];
         Pool.Tx_Large_Used (I) := True;
         if Pool.Tx_Large_Used_Count < Pool.Tx_Large_High_Water then
            Pool.Tx_Large_Used_Count := Pool.Tx_Large_Used_Count + 1;
         end if;
         Slot := Max_Tx_Small_Bufs + I;
         Found := True;
      end if;
   end Alloc_Tx_Large_Slot;

   procedure Release_Tx_Slot
     (Pool : in out Stream_Buf_Pool; Slot : Tx_Pool_Slot)
   with
     Pre  => Is_Valid_Pool (Pool),
     Post => Is_Valid_Pool (Pool)
       and then Pool.Rx_High_Water = Pool.Rx_High_Water'Old,
     Inline
   is
   begin
      if Is_Small_Tx_Slot (Slot) then
         if Pool.Tx_Small_Used (Slot) then
            Pool.Tx_Small_Used (Slot) := False;
            if Pool.Tx_Small_Used_Count > 0 then
               Pool.Tx_Small_Used_Count := Pool.Tx_Small_Used_Count - 1;
            end if;
            Pool.Tx_Small_Hint := Slot - 1;
         end if;
      elsif Is_Large_Tx_Slot (Slot) then
         declare
            L_Idx : constant Tx_Large_Idx := Slot - Max_Tx_Small_Bufs;
         begin
            if Pool.Tx_Large_Used (L_Idx) then
               Pool.Tx_Large_Used (L_Idx) := False;
               if Pool.Tx_Large_Used_Count > 0 then
                  Pool.Tx_Large_Used_Count := Pool.Tx_Large_Used_Count - 1;
               end if;
            end if;
         end;
      end if;
   end Release_Tx_Slot;

   procedure Alloc_Rx_Slot
     (Pool  : in out Stream_Buf_Pool;
      Slot  : out Rx_Pool_Slot;
      Found : out Boolean)
   with
     Pre  => Is_Valid_Pool (Pool),
     Post => Is_Valid_Pool (Pool)
       and then Pool.Tx_Small_High_Water = Pool.Tx_Small_High_Water'Old
       and then Pool.Tx_Large_High_Water = Pool.Tx_Large_High_Water'Old
       and then Pool.Rx_High_Water >= Pool.Rx_High_Water'Old
       and then (if Found then
                   Slot in Rx_Pool_Idx
                   and then Slot <= Pool.Rx_High_Water
                 else Slot = 0)
   is
      I : Rx_Pool_Idx;
   begin
      Slot := 0;
      Found := False;
      for R in 1 .. Pool.Rx_High_Water loop
         pragma Loop_Invariant
           (not Found
            and then Slot = 0
            and then Is_Valid_Pool (Pool)
            and then Pool.Rx_High_Water = Pool.Rx_High_Water'Loop_Entry);
         I := Rx_Pool_Idx (R);
         if not Pool.Rx_Used (I) then
            Pool.Rx_Used (I) := True;
            Slot := I;
            Found := True;
            return;
         end if;
      end loop;
      if Pool.Rx_High_Water < Max_Rx_Pool_Bufs then
         Pool.Rx_High_Water := Pool.Rx_High_Water + 1;
         I := Pool.Rx_High_Water;
         Pool.Rx_Bufs (I) := [others => 0];
         Pool.Rx_Used (I) := True;
         Slot := I;
         Found := True;
      end if;
   end Alloc_Rx_Slot;

   procedure Release_Rx_Slot
     (Pool : in out Stream_Buf_Pool; Slot : Rx_Pool_Slot)
   with
     Pre  => Is_Valid_Pool (Pool),
     Post => Is_Valid_Pool (Pool),
     Inline
   is
   begin
      if Slot > 0 then
         Pool.Rx_Used (Slot) := False;
      end if;
   end Release_Rx_Slot;

   procedure Release_All_Buffers
     (M : in out Stream_Manager; Pool : in out Stream_Buf_Pool) is
   begin
      for I in Stream_Index loop
         pragma
           Loop_Invariant
             (Is_Valid_Pool (Pool)
              and then (for all K in 1 .. I - 1 =>
                          M.Streams (K).Tx_Buf_Slot = 0
                          and then M.Streams (K).Rx_Buf_Slot = 0
                          and then M.Streams (K).Send_Offset = 0
                          and then M.Streams (K).Recv_Offset = 0));
         if M.Streams (I).Tx_Buf_Slot > 0 then
            Release_Tx_Slot (Pool, M.Streams (I).Tx_Buf_Slot);
            M.Streams (I).Tx_Buf_Slot := 0;
         end if;
         if M.Streams (I).Rx_Buf_Slot > 0 then
            Release_Rx_Slot (Pool, M.Streams (I).Rx_Buf_Slot);
            M.Streams (I).Rx_Buf_Slot := 0;
         end if;
         M.Streams (I).Send_Offset := 0;
         M.Streams (I).Send_Next := 0;
         M.Streams (I).Recv_Offset := 0;
         M.Streams (I).Recv_Contig := 0;
      end loop;
   end Release_All_Buffers;

   function Advance_Head_Cap
     (Head : Stream_Ring_Pos; Shift : Stream_Buf_Len; Cap : Positive)
      return Stream_Ring_Pos
   with
     Inline,
     Pre  => Cap <= Stream_Buffer_Size and then Head < Cap,
     Post => Advance_Head_Cap'Result < Cap
   is
   begin
      return (Head + Shift) mod Cap;
   end Advance_Head_Cap;

   function Advance_Head
     (Head : Stream_Ring_Pos; Shift : Stream_Buf_Len) return Stream_Ring_Pos
   with Inline
   is
   begin
      return (Head + Shift) mod Stream_Buffer_Size;
   end Advance_Head;

   procedure Write_Ring
     (Buf      : in out Byte_Array;
      Head     : Natural;
      Dest_Off : Natural;
      Data     : Byte_Array;
      Src_Skip : Natural;
      Len      : Natural)
   with
     Pre =>
       Buf'First = 1
       and then Buf'Length >= 1
       and then Buf'Length <= Stream_Buffer_Size
       and then Head < Buf'Length
       and then Dest_Off <= Buf'Length
       and then Len <= Buf'Length - Dest_Off
       and then Src_Skip <= Data'Length
       and then Len <= Data'Length - Src_Skip
   is
      Cap         : constant Positive := Buf'Length;
      Phys        : constant Natural := (Head + Dest_Off) mod Cap;
      First_Part  : constant Natural := Natural'Min (Len, Cap - Phys);
      Second_Part : constant Natural := Len - First_Part;
   begin
      if First_Part > 0 then
         Buf (Phys + 1 .. Phys + First_Part) :=
           Data (Data'First + Src_Skip .. Data'First + Src_Skip + (First_Part - 1));
      end if;
      if Second_Part > 0 then
         Buf (1 .. Second_Part) :=
           Data (Data'First + Src_Skip + First_Part
                 .. Data'First + Src_Skip + First_Part + (Second_Part - 1));
      end if;
   end Write_Ring;

   procedure Copy_Small_To_Large
     (Src  : Small_Tx_Buffer;
      Head : Natural;
      Len  : Natural;
      Dst  : in out Stream_Buffer)
   with Pre => Head < Small_Tx_Buf_Size and then Len <= Small_Tx_Buf_Size
   is
      First_Part  : constant Natural :=
        Natural'Min (Len, Small_Tx_Buf_Size - Head);
      Second_Part : constant Natural := Len - First_Part;
   begin
      if First_Part > 0 then
         Dst (1 .. First_Part) := Src (Head + 1 .. Head + First_Part);
      end if;
      if Second_Part > 0 then
         Dst (1 + First_Part .. First_Part + Second_Part) := Src (1 .. Second_Part);
      end if;
   end Copy_Small_To_Large;

   procedure Read_Ring
     (Buf     : Byte_Array;
      Head    : Natural;
      Src_Off : Natural;
      Out_Buf : out Byte_Array;
      Len     : Natural)
   with
     Relaxed_Initialization => Out_Buf,
     Pre                    =>
       Buf'First = 1
       and then Buf'Length >= 1
       and then Buf'Length <= Stream_Buffer_Size
       and then Head < Buf'Length
       and then Src_Off <= Buf'Length
       and then Len <= Buf'Length - Src_Off
       and then Len <= Out_Buf'Length,
     Post                   => Out_Buf'Initialized
   is
      Cap         : constant Positive := Buf'Length;
      Phys        : constant Natural := (Head + Src_Off) mod Cap;
      First_Part  : constant Natural := Natural'Min (Len, Cap - Phys);
      Second_Part : constant Natural := Len - First_Part;
   begin
      if Len = 0 then
         Out_Buf := [others => 0];
         return;
      end if;
      if Len < Out_Buf'Length then
         Out_Buf (Out_Buf'First + Len .. Out_Buf'Last) := [others => 0];
      end if;
      for I in 0 .. First_Part - 1 loop
         pragma Loop_Invariant (Phys + First_Part <= Cap);
         pragma
           Loop_Invariant
             (for all K in Out_Buf'Range =>
                (if K - Out_Buf'First < I or else K - Out_Buf'First >= Len
                 then Out_Buf (K)'Initialized));
         Out_Buf (Out_Buf'First + I) := Buf (Phys + 1 + I);
      end loop;
      for I in 0 .. Second_Part - 1 loop
         pragma Loop_Invariant (Second_Part <= Cap);
         pragma
           Loop_Invariant
             (for all K in Out_Buf'Range =>
                (if K - Out_Buf'First < First_Part + I
                   or else K - Out_Buf'First >= Len
                 then Out_Buf (K)'Initialized));
         Out_Buf (Out_Buf'First + First_Part + I) := Buf (1 + I);
      end loop;
   end Read_Ring;

   procedure Read_Ring_Direct
     (Buf     : Byte_Array;
      Head    : Natural;
      Src_Off : Natural;
      Dst     : in out Datagram_Buffer;
      Dst_Off : Positive;
      Len     : Natural)
   with
     Pre =>
       Buf'First = 1
       and then Buf'Length >= 1
       and then Buf'Length <= Stream_Buffer_Size
       and then Head < Buf'Length
       and then Src_Off <= Buf'Length
       and then Len <= Buf'Length - Src_Off
       and then Dst_Off <= Dst'Last + 1
       and then Len <= Dst'Last - Dst_Off + 1
   is
      Cap         : constant Positive := Buf'Length;
      Phys        : constant Natural := (Head + Src_Off) mod Cap;
      First_Part  : constant Natural := Natural'Min (Len, Cap - Phys);
      Second_Part : constant Natural := Len - First_Part;
   begin
      if First_Part > 0 then
         Dst (Dst_Off .. Dst_Off + First_Part - 1) :=
           Buf (Phys + 1 .. Phys + First_Part);
      end if;
      if Second_Part > 0 then
         Dst (Dst_Off + First_Part .. Dst_Off + First_Part + Second_Part - 1) :=
           Buf (1 .. Second_Part);
      end if;
   end Read_Ring_Direct;

   procedure Read_Tx_Slot
     (Pool    : Stream_Buf_Pool;
      Slot    : Tx_Pool_Idx;
      Head    : Stream_Ring_Pos;
      Src_Off : Stream_Buf_Len;
      Out_Buf : out Byte_Array;
      Len     : Natural)
   with
     Pre =>
       Is_Valid_Pool (Pool)
       and then Head < Tx_Slot_Cap (Slot)
       and then Src_Off <= Tx_Slot_Cap (Slot)
       and then Len <= Tx_Slot_Cap (Slot) - Src_Off
       and then Len <= Out_Buf'Length
   is
   begin
      if Is_Small_Tx_Slot (Slot) then
         if Slot > Pool.Tx_Small_High_Water then
            Out_Buf := [others => 0];
            return;
         end if;
         Read_Ring (Pool.Tx_Small_Bufs (Slot), Head, Src_Off, Out_Buf, Len);
      else
         if Slot - Max_Tx_Small_Bufs > Pool.Tx_Large_High_Water then
            Out_Buf := [others => 0];
            return;
         end if;
         Read_Ring
           (Pool.Tx_Large_Bufs (Slot - Max_Tx_Small_Bufs),
            Head,
            Src_Off,
            Out_Buf,
            Len);
      end if;
   end Read_Tx_Slot;

   procedure Read_Tx_Slot_Direct
     (Pool    : Stream_Buf_Pool;
      Slot    : Tx_Pool_Idx;
      Head    : Stream_Ring_Pos;
      Src_Off : Stream_Buf_Len;
      Dst     : in out Datagram_Buffer;
      Dst_Off : Positive;
      Len     : Natural)
   with
     Pre =>
       Is_Valid_Pool (Pool)
       and then Head < Tx_Slot_Cap (Slot)
       and then Src_Off <= Tx_Slot_Cap (Slot)
       and then Len <= Tx_Slot_Cap (Slot) - Src_Off
       and then Dst_Off <= Dst'Last + 1
       and then Len <= Dst'Last - Dst_Off + 1
   is
   begin
      if Is_Small_Tx_Slot (Slot) then
         if Slot > Pool.Tx_Small_High_Water then
            return;
         end if;
         Read_Ring_Direct
           (Pool.Tx_Small_Bufs (Slot), Head, Src_Off, Dst, Dst_Off, Len);
      else
         if Slot - Max_Tx_Small_Bufs > Pool.Tx_Large_High_Water then
            return;
         end if;
         Read_Ring_Direct
           (Pool.Tx_Large_Bufs (Slot - Max_Tx_Small_Bufs),
            Head,
            Src_Off,
            Dst,
            Dst_Off,
            Len);
      end if;
   end Read_Tx_Slot_Direct;

   procedure Store_Valid_Stream
     (M : in out Stream_Manager; Idx : Stream_Index; S : Stream_Entry)
   with
     Pre  =>
       Is_Valid_Stream (S)
       and then (for all I in Stream_Index => Is_Valid_Stream (M.Streams (I)))
       and then M.Conn_Data_Sent <= M.Conn_Max_Data_Send
       and then M.Conn_Data_Received <= M.Conn_Max_Data_Recv
       and then M.Recv_Max_Streams_Bidi <= Protocol_Max_Streams
       and then M.Recv_Max_Streams_Uni <= Protocol_Max_Streams
       and then M.Send_Max_Streams_Bidi <= Protocol_Max_Streams
       and then M.Send_Max_Streams_Uni <= Protocol_Max_Streams,
     Post =>
       Is_Valid_Manager (M)
       and then M.Streams (Idx) = S
       and then M.Active_Count = M'Old.Active_Count
       and then M.Conn_Data_Sent = M'Old.Conn_Data_Sent
       and then M.Retx = M'Old.Retx
   is
   begin
      M.Streams (Idx) := S;
   end Store_Valid_Stream;

   procedure Bump_Conn_Recv (M : in out Stream_Manager; New_Byt : U64)
   with
     Pre  =>
       Is_Valid_Manager (M)
       and then New_Byt <= M.Conn_Max_Data_Recv - M.Conn_Data_Received,
     Post => Is_Valid_Manager (M) and then M.Streams = M'Old.Streams
   is
   begin
      M.Conn_Data_Received := M.Conn_Data_Received + New_Byt;
   end Bump_Conn_Recv;

   procedure Update_Conn_Recv_Flow
     (M             : in out Stream_Manager;
      Take          : U64;
      Old_Conn      : U64;
      Need_Stm_Flow : Boolean)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M) and then M.Streams = M'Old.Streams
   is
   begin
      if Need_Stm_Flow then
         M.Pending_Stream_Flow := True;
      end if;
      if Take <= Max_VarInt and then M.Conn_Max_Data_Recv <= Max_VarInt - Take
      then
         M.Conn_Max_Data_Recv := M.Conn_Max_Data_Recv + Take;
         if M.Conn_Max_Data_Recv < 524_288
           or else (Old_Conn / 262_144) /= (M.Conn_Data_Received / 262_144)
         then
            M.Pending_Max_Data := True;
         end if;
      end if;
   end Update_Conn_Recv_Flow;

   procedure Ensure_Valid_Manager (M : in out Stream_Manager) is
      Ok : Boolean :=
        M.Conn_Data_Sent <= M.Conn_Max_Data_Send
        and then M.Conn_Data_Received <= M.Conn_Max_Data_Recv
        and then M.Recv_Max_Streams_Bidi <= Protocol_Max_Streams
        and then M.Recv_Max_Streams_Uni <= Protocol_Max_Streams
        and then M.Send_Max_Streams_Bidi <= Protocol_Max_Streams
        and then M.Send_Max_Streams_Uni <= Protocol_Max_Streams;
   begin
      if Ok then
         for I in Stream_Index loop
            pragma
              Loop_Invariant
                (M.Conn_Data_Sent <= M.Conn_Max_Data_Send
                 and then M.Conn_Data_Received <= M.Conn_Max_Data_Recv
                 and then M.Recv_Max_Streams_Bidi <= Protocol_Max_Streams
                 and then M.Recv_Max_Streams_Uni <= Protocol_Max_Streams
                 and then M.Send_Max_Streams_Bidi <= Protocol_Max_Streams
                 and then M.Send_Max_Streams_Uni <= Protocol_Max_Streams
                 and then Ok
                 and then
                   (for all K in 1 .. I - 1 =>
                      Is_Valid_Stream (M.Streams (K))));
            if not Is_Valid_Stream (M.Streams (I)) then
               Ok := False;
               exit;
            end if;
         end loop;
      end if;
      if not Ok then
         Init
           (M,
            Conn_Limit   => Default_Server_App_Config.Initial_Max_Data,
            Stream_Limit => Default_Server_App_Config.Initial_Max_Stream_Data);
      end if;
   end Ensure_Valid_Manager;

   procedure Init
     (M : out Stream_Manager; Conn_Limit : U64; Stream_Limit : U64) is
   begin
      M := Default_Stream_Manager;
      M.Conn_Max_Data_Send := Conn_Limit;
      M.Conn_Max_Data_Recv := Conn_Limit;
      M.Default_Stream_Limit := Stream_Limit;
      M.Default_Recv_Stream_Limit := Stream_Limit;
      M.Default_Send_Bidi_Limit := Stream_Limit;
      M.Default_Send_Uni_Limit := Stream_Limit;
   end Init;

   procedure Reset_Manager
     (M            : in out Stream_Manager;
      Pool         : in out Stream_Buf_Pool;
      Conn_Limit   : U64;
      Stream_Limit : U64) is
   begin
      for I in Stream_Index loop
         pragma Loop_Invariant (Is_Valid_Pool (Pool));
         Release_Tx_Slot (Pool, M.Streams (I).Tx_Buf_Slot);
         Release_Rx_Slot (Pool, M.Streams (I).Rx_Buf_Slot);
      end loop;
      Init (M, Conn_Limit => Conn_Limit, Stream_Limit => Stream_Limit);
   end Reset_Manager;

   function Has_Active_Retx
     (M : Stream_Manager; Stream_ID : VarInt_Value) return Boolean is
   begin
      for I in Retx_Index loop
         pragma Loop_Invariant (True);
         if M.Retx (I).Active and then M.Retx (I).Stream_ID = Stream_ID then
            return True;
         end if;
      end loop;
      return False;
   end Has_Active_Retx;

   procedure Find_Stream
     (M         : Stream_Manager;
      Stream_ID : VarInt_Value;
      Found     : out Boolean;
      Idx       : out Stream_Index) is
   begin
      Found := False;
      Idx := Stream_Index'First;
      for I in Stream_Index loop
         pragma Loop_Invariant
           (not Found
            and then (for all J in Stream_Index'First .. I - 1 =>
                        M.Streams (J).State = Unused or else M.Streams (J).ID /= Stream_ID));
         if M.Streams (I).State /= Unused and then M.Streams (I).ID = Stream_ID
         then
            Found := True;
            Idx := I;
            return;
         end if;
      end loop;
   end Find_Stream;

   procedure Open_Stream_Slot
     (M         : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Is_Local  : Boolean;
      Idx       : out Stream_Index;
      Status    : out Status_Code)
   with
     Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool),
     Post =>
       Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then
         (if Status = Ok
          then
            M.Streams (Idx).State /= Unused
            and then M.Streams (Idx).ID = Stream_ID)
   is
      Found  : Boolean;
      Is_Uni : constant Boolean := (Stream_ID mod 4) >= 2;
      SLim   : constant U64 :=
        (if Is_Uni
         then M.Default_Send_Uni_Limit
         else M.Default_Send_Bidi_Limit);

      procedure Init_Slot (Slot : Stream_Index; Was_Unused : Boolean)
      with
        Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool),
        Post =>
          Is_Valid_Manager (M)
          and then Is_Valid_Pool (Pool)
          and then M.Streams (Slot).State /= Unused
          and then M.Streams (Slot).ID = Stream_ID
      is
         S : Stream_Entry := Empty_Stream;
      begin
         Release_Tx_Slot (Pool, M.Streams (Slot).Tx_Buf_Slot);
         Release_Rx_Slot (Pool, M.Streams (Slot).Rx_Buf_Slot);
         if not Was_Unused
           and then M.Streams (Slot).State = Closed
           and then not M.Streams (Slot).Is_Local
           and then not M.Streams (Slot).Counted_Closed
         then
            if M.Streams (Slot).Is_Uni then
               if M.Closed_Peer_Uni < Protocol_Max_Streams then
                  M.Closed_Peer_Uni := M.Closed_Peer_Uni + 1;
               end if;
            else
               if M.Closed_Peer_Bidi < Protocol_Max_Streams then
                  M.Closed_Peer_Bidi := M.Closed_Peer_Bidi + 1;
               end if;
            end if;
         end if;
         if Was_Unused and then M.Active_Count < Max_Streams then
            M.Active_Count := M.Active_Count + 1;
         end if;
         S.State := Open;
         S.ID := Stream_ID;
         S.Is_Local := Is_Local;
         S.Is_Uni := Is_Uni;
         S.Send_Max_Offset := SLim;
         S.Recv_Max_Offset := M.Default_Recv_Stream_Limit;
         M.Streams (Slot) := S;
         pragma Assert (Is_Valid_Stream (M.Streams (Slot)));
         pragma
           Assert
             (for all K in Stream_Index => Is_Valid_Stream (M.Streams (K)));
      end Init_Slot;
   begin
      Find_Stream (M, Stream_ID, Found, Idx);
      if Found then
         Status := Ok;
         return;
      end if;

      --  1st pass: unused slots, then Closed & fully drained slots
      for I in Stream_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if M.Streams (I).State = Unused
           or else
             (M.Streams (I).State = Closed
              and then M.Streams (I).Fin_Dispatched
              and then M.Streams (I).Send_Offset = 0
              and then M.Streams (I).Recv_Contig = 0
              and then not M.Streams (I).Reset_Pending
              and then not Has_Active_Retx (M, M.Streams (I).ID))
         then
            Init_Slot (I, M.Streams (I).State = Unused);
            Idx := I;
            Status := Ok;
            return;
         end if;
      end loop;

      --  2nd fallback: recycle Closed & Fin_Dispatched slot without active retx
      for I in Stream_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if M.Streams (I).State = Closed
           and then M.Streams (I).Fin_Dispatched
           and then M.Streams (I).Recv_Contig = 0
           and then not M.Streams (I).Reset_Pending
           and then not Has_Active_Retx (M, M.Streams (I).ID)
         then
            Init_Slot (I, False);
            Idx := I;
            Status := Ok;
            return;
         end if;
      end loop;

      pragma Assert (Is_Valid_Manager (M));
      M.Last_Proto_Status := Stream_Err_Buffer_Full;
      Idx := Stream_Index'First;
      Status := Table_Full;
   end Open_Stream_Slot;

   procedure Open_Stream
     (M         : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Idx       : out Stream_Index;
      Status    : out Status_Code) is
   begin
      Open_Stream_Slot
        (M, Pool, Stream_ID, Is_Local => False, Idx => Idx, Status => Status);
   end Open_Stream;

   procedure Set_Stream_Error
     (M : in out Stream_Manager; P_Stat : Stream_Proto_Status; P_Err : U64)
   with
     Pre  => Is_Valid_Manager (M),
     Post =>
       Is_Valid_Manager (M)
       and then M.Streams = M'Old.Streams
       and then M.Active_Count = M'Old.Active_Count
       and then M.Conn_Data_Sent = M'Old.Conn_Data_Sent
       and then M.Conn_Max_Data_Send = M'Old.Conn_Max_Data_Send
       and then M.Conn_Data_Received = M'Old.Conn_Data_Received
       and then M.Conn_Max_Data_Recv = M'Old.Conn_Max_Data_Recv
       and then M.Recv_Max_Streams_Bidi = M'Old.Recv_Max_Streams_Bidi
       and then M.Recv_Max_Streams_Uni = M'Old.Recv_Max_Streams_Uni
       and then M.Send_Max_Streams_Bidi = M'Old.Send_Max_Streams_Bidi
       and then M.Send_Max_Streams_Uni = M'Old.Send_Max_Streams_Uni
       and then M.Last_Proto_Status = P_Stat
       and then M.Last_Proto_Error = P_Err
   is
   begin
      M.Last_Proto_Status := P_Stat;
      M.Last_Proto_Error := P_Err;
   end Set_Stream_Error;

   procedure Bump_Peer_Stream_Count
     (M : in out Stream_Manager; Is_Bidi : Boolean; Need_Count : U64)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M) and then M.Streams = M'Old.Streams
   is
   begin
      if Is_Bidi then
         if Need_Count > M.Highest_Peer_Bidi_Count then
            M.Highest_Peer_Bidi_Count := Need_Count;
         end if;
      else
         if Need_Count > M.Highest_Peer_Uni_Count then
            M.Highest_Peer_Uni_Count := Need_Count;
         end if;
      end if;
   end Bump_Peer_Stream_Count;

   procedure Open_Peer_Stream
     (M         : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Is_Server : Boolean;
      Idx       : out Stream_Index;
      Status    : out Status_Code)
   with
     Pre  => Is_Valid_Manager (M) and then Is_Valid_Pool (Pool),
     Post =>
       Is_Valid_Manager (M)
       and then Is_Valid_Pool (Pool)
       and then
         (if Status = Ok
          then
            M.Streams (Idx).State /= Unused
            and then M.Streams (Idx).ID = Stream_ID)
   is
      Found      : Boolean;
      SType      : constant U64 := Stream_ID mod 4;
      Need_Count : U64;
      Peer_Init  : constant Boolean :=
        (if Is_Server
         then
           (SType = Stream_Type_Client_Bidi
            or else SType = Stream_Type_Client_Uni)
         else
           (SType = Stream_Type_Server_Bidi
            or else SType = Stream_Type_Server_Uni));
   begin
      Set_Stream_Error (M, Stream_Ok, Err_No_Error);

      Find_Stream (M, Stream_ID, Found, Idx);
      if Found then
         Status := Ok;
         return;
      end if;

      if not Peer_Init then
         Set_Stream_Error (M, Stream_Err_State, Err_Stream_State_Error);
         Idx := Stream_Index'First;
         Status := Invalid_Header;
         return;
      end if;

      Need_Count := (Stream_ID / 4) + 1;
      if SType = Stream_Type_Client_Bidi
        or else SType = Stream_Type_Server_Bidi
      then
         if Need_Count > M.Recv_Max_Streams_Bidi then
            Set_Stream_Error (M, Stream_Err_Limit, Err_Stream_Limit_Error);
            Idx := Stream_Index'First;
            Status := Invalid_Header;
            return;
         end if;
      else
         if Need_Count > M.Recv_Max_Streams_Uni then
            Set_Stream_Error (M, Stream_Err_Limit, Err_Stream_Limit_Error);
            Idx := Stream_Index'First;
            Status := Invalid_Header;
            return;
         end if;
      end if;

      Open_Stream_Slot
        (M, Pool, Stream_ID, Is_Local => False, Idx => Idx, Status => Status);
      if Status = Ok then
         Bump_Peer_Stream_Count
           (M,
            Is_Bidi    =>
              (SType = Stream_Type_Client_Bidi
               or else SType = Stream_Type_Server_Bidi),
            Need_Count => Need_Count);
      end if;
   end Open_Peer_Stream;

   --  Record [Lo .. Hi] inside an Interval_Array and return contiguous length from 0.
   procedure Record_Interval
     (Ranges : in out Interval_Array;
      Lo     : Stream_Buf_Len;
      Hi     : Stream_Buf_Len;
      Contig : out Stream_Buf_Len)
   with Pre => Lo <= Hi, Post => Contig <= Stream_Buffer_Size
   is
      Placed : Boolean := False;
      Cur    : Stream_Buf_Len := 0;
   begin
      if Hi > Lo then
         declare
            New_Lo : Stream_Buf_Len := Lo;
            New_Hi : Stream_Buf_Len := Hi;
         begin
            --  Merge all overlapping or adjacent intervals into [New_Lo .. New_Hi]
            for I in Range_Index loop
               pragma Loop_Invariant (New_Lo <= New_Hi);
               if Ranges (I).Active
                 and then New_Lo <= Ranges (I).Hi
                 and then New_Hi >= Ranges (I).Lo
               then
                  if Ranges (I).Lo < New_Lo then
                     New_Lo := Ranges (I).Lo;
                  end if;
                  if Ranges (I).Hi > New_Hi then
                     New_Hi := Ranges (I).Hi;
                  end if;
                  Ranges (I) := Empty_Interval;
               end if;
            end loop;

            for I in Range_Index loop
               pragma Loop_Invariant (New_Lo <= New_Hi);
               if not Ranges (I).Active then
                  Ranges (I) := (Active => True, Lo => New_Lo, Hi => New_Hi);
                  Placed     := True;
                  exit;
               end if;
            end loop;
         end;
         pragma Unreferenced (Placed);
      end if;

      for Pass in Range_Index loop
         pragma Loop_Invariant (Cur <= Stream_Buffer_Size);
         declare
            Advanced : Boolean := False;
         begin
            for I in Range_Index loop
               pragma Loop_Invariant (Cur <= Stream_Buffer_Size);
               if Ranges (I).Active
                 and then Ranges (I).Lo <= Cur
                 and then Ranges (I).Hi > Cur
               then
                  Cur := Ranges (I).Hi;
                  Advanced := True;
               end if;
            end loop;
            exit when not Advanced;
         end;
      end loop;
      Contig := Cur;
   end Record_Interval;

   procedure Slide_Intervals
     (Ranges : in out Interval_Array; Shift : Stream_Buf_Len) is
   begin
      if Shift = 0 then
         return;
      end if;
      for I in Range_Index loop
         pragma Loop_Invariant (True);
         if Ranges (I).Active then
            if Ranges (I).Hi <= Shift then
               Ranges (I) := Empty_Interval;
            else
               Ranges (I).Lo :=
                 (if Ranges (I).Lo > Shift then Ranges (I).Lo - Shift else 0);
               Ranges (I).Hi := Ranges (I).Hi - Shift;
            end if;
         end if;
      end loop;
   end Slide_Intervals;

   procedure Write_Send
     (M      : in out Stream_Manager;
      Pool   : in out Stream_Buf_Pool;
      Idx    : Stream_Index;
      Data   : Byte_Array;
      Is_Fin : Boolean;
      Status : out Status_Code)
   is
      Cur_Off : constant Stream_Buf_Len := M.Streams (Idx).Send_Offset;
      Base    : constant U64 := M.Streams (Idx).Send_Base;
      Add_Len : constant Natural := Data'Length;
   begin
      if (not M.Streams (Idx).Is_Local) and then M.Streams (Idx).Is_Uni then
         Status := Closed;
         return;
      end if;

      if M.Streams (Idx).Fin_Sent or else M.Streams (Idx).Reset_Sent then
         Status := Closed;
         return;
      end if;

      if Add_Len > Stream_Buffer_Size - Cur_Off then
         Status := Buffer_Too_Small;
         return;
      end if;

      declare
         New_Off : constant Stream_Buf_Len := Cur_Off + Add_Len;
      begin
         if Base > U64'Last - U64 (New_Off)
           or else Base + U64 (New_Off) > M.Streams (Idx).Send_Max_Offset
           or else U64 (Add_Len) > M.Conn_Max_Data_Send - M.Conn_Data_Sent
         then
            Status := Buffer_Too_Small;
            return;
         end if;

         declare
            S        : Stream_Entry := M.Streams (Idx);
            New_Slot : Tx_Pool_Slot;
            Got_Slot : Boolean;
         begin
            pragma Assert (Is_Valid_Stream (S));
            pragma Assert (S.Recv_Base <= U64'Last - U64 (S.Recv_Offset));
            pragma
              Assert (S.Recv_Base + U64 (S.Recv_Offset) <= S.Recv_Max_Offset);
            pragma Assert (S.Recv_Contig <= S.Recv_Offset);
            pragma Assert (if S.Recv_Offset > 0 then S.Rx_Buf_Slot > 0);
            pragma
              Assert
                (if Cur_Off > 0
                 then
                   S.Tx_Buf_Slot > 0
                   and then Cur_Off <= Tx_Slot_Cap (S.Tx_Buf_Slot)
                   and then S.Send_Head < Tx_Slot_Cap (S.Tx_Buf_Slot));

            if Add_Len > 0 then
               if S.Tx_Buf_Slot > 0
                 and then ((Is_Small_Tx_Slot (S.Tx_Buf_Slot)
                            and then S.Tx_Buf_Slot > Pool.Tx_Small_High_Water)
                           or else (Is_Large_Tx_Slot (S.Tx_Buf_Slot)
                                    and then S.Tx_Buf_Slot - Max_Tx_Small_Bufs
                                             > Pool.Tx_Large_High_Water))
               then
                  Status := Buffer_Too_Small;
                  return;
               end if;
               if Cur_Off = 0 then
                  S.Send_Head := 0;
               end if;
               if S.Tx_Buf_Slot = 0 then
                  if New_Off <= Small_Tx_Buf_Size then
                     Alloc_Tx_Small_Slot (Pool, New_Slot, Got_Slot);
                     if not Got_Slot then
                        Alloc_Tx_Large_Slot (Pool, New_Slot, Got_Slot);
                     end if;
                  else
                     Alloc_Tx_Large_Slot (Pool, New_Slot, Got_Slot);
                  end if;
                  if not Got_Slot then
                     Status := Buffer_Too_Small;
                     return;
                  end if;
                  S.Tx_Buf_Slot := New_Slot;
                  S.Send_Head := 0;
               elsif Is_Small_Tx_Slot (S.Tx_Buf_Slot)
                 and then New_Off > Small_Tx_Buf_Size
               then
                  --  Promote stream from 2 KB small slot to 80 KB large slot transparently.
                  Alloc_Tx_Large_Slot (Pool, New_Slot, Got_Slot);
                  if not Got_Slot then
                     Status := Buffer_Too_Small;
                     return;
                  end if;
                  if Cur_Off > 0
                    and then S.Tx_Buf_Slot <= Pool.Tx_Small_High_Water
                    and then New_Slot - Max_Tx_Small_Bufs <= Pool.Tx_Large_High_Water
                  then
                     Copy_Small_To_Large
                       (Src  => Pool.Tx_Small_Bufs (S.Tx_Buf_Slot),
                        Head => S.Send_Head,
                        Len  => Cur_Off,
                        Dst  =>
                          Pool.Tx_Large_Bufs (New_Slot - Max_Tx_Small_Bufs));
                  end if;
                  Release_Tx_Slot (Pool, S.Tx_Buf_Slot);
                  S.Tx_Buf_Slot := New_Slot;
                  S.Send_Head := 0;
               end if;

               if Is_Small_Tx_Slot (S.Tx_Buf_Slot) then
                  if S.Tx_Buf_Slot > Pool.Tx_Small_High_Water then
                     Status := Buffer_Too_Small;
                     return;
                  end if;
                  Write_Ring
                    (Pool.Tx_Small_Bufs (S.Tx_Buf_Slot),
                     S.Send_Head,
                     Cur_Off,
                     Data,
                     0,
                     Add_Len);
               else
                  if S.Tx_Buf_Slot - Max_Tx_Small_Bufs > Pool.Tx_Large_High_Water then
                     Status := Buffer_Too_Small;
                     return;
                  end if;
                  Write_Ring
                    (Pool.Tx_Large_Bufs (S.Tx_Buf_Slot - Max_Tx_Small_Bufs),
                     S.Send_Head,
                     Cur_Off,
                     Data,
                     0,
                     Add_Len);
               end if;
            end if;

            S.Send_Offset := New_Off;
            pragma
              Assert
                (if S.Send_Offset > 0
                 then
                   S.Tx_Buf_Slot > 0
                   and then S.Send_Offset <= Tx_Slot_Cap (S.Tx_Buf_Slot)
                   and then S.Send_Head < Tx_Slot_Cap (S.Tx_Buf_Slot));
            if Base + U64 (New_Off) > S.Max_Sent_Offset then
               S.Max_Sent_Offset := Base + U64 (New_Off);
            end if;
            M.Conn_Data_Sent := M.Conn_Data_Sent + U64 (Add_Len);

            if Is_Fin then
               S.Fin_Sent := True;
               if S.Fin_Received or else S.Is_Uni then
                  S.State := Closed;
               else
                  S.State := Half_Closed_Local;
               end if;
            end if;

            pragma Assert (Is_Valid_Stream (S));
            Store_Valid_Stream (M, Idx, S);
         end;
      end;
      Status := Ok;
   end Write_Send;

   procedure Receive_Data
     (M         : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Offset    : VarInt_Value;
      Data      : Byte_Array;
      Is_Fin    : Boolean;
      Idx       : out Stream_Index;
      Status    : out Status_Code;
      Is_Server : Boolean := True)
   is
      SType     : constant U64 := Stream_ID mod 4;
      Base      : U64;
      Chunk_End : U64;
      Max_Seen  : U64;
      Skip_Head : Natural := 0;
      Rel_Lo    : Stream_Buf_Len;
      Rel_Hi    : Stream_Buf_Len;
      Copy_Len  : Natural;
      Cur_High  : Stream_Buf_Len;
      New_Bytes : U64;
      New_Cont  : Stream_Buf_Len;
      St        : Status_Code;
   begin
      Set_Stream_Error (M, Stream_Ok, Err_No_Error);
      Idx := Stream_Index'First;

      --  RFC 9000 Section 2.1: peer MUST NOT send STREAM frames on our uni streams.
      if (Is_Server and then SType = Stream_Type_Server_Uni)
        or else (not Is_Server and then SType = Stream_Type_Client_Uni)
      then
         Set_Stream_Error (M, Stream_Err_State, Err_Stream_State_Error);
         Status := Invalid_Header;
         return;
      end if;

      if Offset > Max_VarInt - U64 (Data'Length) then
         Set_Stream_Error (M, Stream_Err_Final_Size, Err_Frame_Encoding_Error);
         Status := Invalid_Header;
         return;
      end if;
      Chunk_End := Offset + U64 (Data'Length);

      Open_Peer_Stream (M, Pool, Stream_ID, Is_Server, Idx, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      pragma Assert (Is_Valid_Stream (M.Streams (Idx)));

      Base := M.Streams (Idx).Recv_Base;

      if Chunk_End > M.Streams (Idx).Recv_Max_Offset then
         Set_Stream_Error (M, Stream_Err_Flow_Control, Err_Flow_Control_Error);
         Status := Buffer_Too_Small;
         return;
      end if;

      Max_Seen :=
        U64'Max
          (M.Streams (Idx).Max_Recv_Seen,
           Base + U64 (M.Streams (Idx).Recv_Offset));
      if M.Streams (Idx).Has_Fin_Offset then
         if (Is_Fin and then Chunk_End /= M.Streams (Idx).Fin_Offset)
           or else Chunk_End > M.Streams (Idx).Fin_Offset
         then
            Set_Stream_Error (M, Stream_Err_Final_Size, Err_Final_Size_Error);
            Status := Invalid_Header;
            return;
         end if;
      elsif Is_Fin and then Chunk_End < Max_Seen then
         Set_Stream_Error (M, Stream_Err_Final_Size, Err_Final_Size_Error);
         Status := Invalid_Header;
         return;
      end if;

      --  If entire chunk precedes Recv_Base, it is a duplicate of already-consumed data
      if Chunk_End <= Base then
         if Is_Fin or else Chunk_End > M.Streams (Idx).Max_Recv_Seen then
            declare
               S : Stream_Entry := M.Streams (Idx);
            begin
               if Chunk_End > S.Max_Recv_Seen then
                  S.Max_Recv_Seen := Chunk_End;
               end if;
               if Is_Fin then
                  S.Has_Fin_Offset := True;
                  S.Fin_Offset := Chunk_End;
                  if Base >= Chunk_End then
                     S.Fin_Received := True;
                     if S.Fin_Sent or else S.Is_Uni then
                        S.State := Closed;
                     else
                        S.State := Half_Closed_Remote;
                     end if;
                  end if;
               end if;
               pragma Assert (Is_Valid_Stream (S));
               Store_Valid_Stream (M, Idx, S);
            end;
         end if;
         Status := Ok;
         return;
      end if;

      if Offset < Base then
         Skip_Head := Natural (Base - Offset);
         Rel_Lo := 0;
      else
         if Offset - Base > U64 (Stream_Buffer_Size) then
            Set_Stream_Error (M, Stream_Err_Buffer_Full, Err_No_Error);
            Status := Buffer_Too_Small;
            return;
         end if;
         Rel_Lo := Natural (Offset - Base);
      end if;

      Copy_Len := Data'Length - Skip_Head;
      if Copy_Len > Stream_Buffer_Size - Rel_Lo then
         Set_Stream_Error (M, Stream_Err_Buffer_Full, Err_No_Error);
         Status := Buffer_Too_Small;
         return;
      end if;
      Rel_Hi := Rel_Lo + Copy_Len;

      if Base > U64'Last - U64 (Rel_Hi)
        or else Base + U64 (Rel_Hi) > M.Streams (Idx).Recv_Max_Offset
      then
         Set_Stream_Error (M, Stream_Err_Flow_Control, Err_Flow_Control_Error);
         Status := Buffer_Too_Small;
         return;
      end if;

      Cur_High := M.Streams (Idx).Recv_Offset;
      if Rel_Hi > Cur_High then
         New_Bytes := U64 (Rel_Hi - Cur_High);
         if New_Bytes > M.Conn_Max_Data_Recv - M.Conn_Data_Received then
            Set_Stream_Error
              (M, Stream_Err_Flow_Control, Err_Flow_Control_Error);
            Status := Buffer_Too_Small;
            return;
         end if;
      else
         New_Bytes := 0;
      end if;

      declare
         S          : Stream_Entry := M.Streams (Idx);
         Tmp_Ranges : Interval_Array := S.Recv_Ranges;
         New_Slot   : Rx_Pool_Slot;
         Got_Slot   : Boolean;
      begin
         pragma Assert (S.State /= Unused);
         pragma Assert (Is_Valid_Stream (S));
         pragma Assert (S.Send_Base <= U64'Last - U64 (S.Send_Offset));
         pragma Assert (S.Send_Base + U64 (S.Send_Offset) <= S.Send_Max_Offset);
         pragma Assert (if Cur_High > 0 then S.Rx_Buf_Slot > 0);
         pragma
           Assert
             (for all I in Stream_Index => Is_Valid_Stream (M.Streams (I)));
         if S.Reset_Received then
            --  RFC 9000 Section 3.2: ignore stream bytes after RESET_STREAM (Final_Size already verified)
            if Chunk_End > S.Max_Recv_Seen then
               S.Max_Recv_Seen := Chunk_End;
            end if;
            pragma Assert (Is_Valid_Stream (S));
            Store_Valid_Stream (M, Idx, S);
            Status := Ok;
            return;
         end if;

         if (Copy_Len > 0 or else Rel_Hi > Cur_High) and then S.Rx_Buf_Slot = 0
         then
            Alloc_Rx_Slot (Pool, New_Slot, Got_Slot);
            if not Got_Slot then
               Set_Stream_Error (M, Stream_Err_Buffer_Full, Err_No_Error);
               Status := Buffer_Too_Small;
               return;
            end if;
            S.Rx_Buf_Slot := New_Slot;
            S.Recv_Head := 0;
         end if;

         if Copy_Len > 0 and then S.Rx_Buf_Slot in 1 .. Pool.Rx_High_Water then
            Write_Ring
              (Pool.Rx_Bufs (S.Rx_Buf_Slot),
               S.Recv_Head,
               Rel_Lo,
               Data,
               Skip_Head,
               Copy_Len);
            pragma Assert (Pool.Rx_Bufs (S.Rx_Buf_Slot)'Initialized);
            pragma Assert (Is_Valid_Pool (Pool));
         end if;
         pragma Assert (Is_Valid_Pool (Pool));

         pragma Assert (S.Recv_Base = Base);
         pragma Assert (S.Recv_Offset = Cur_High);
         pragma Assert (Base + U64 (Rel_Hi) <= S.Recv_Max_Offset);
         pragma Assert (Base + U64 (Cur_High) <= S.Recv_Max_Offset);
         if Rel_Hi > Cur_High then
            S.Recv_Offset := Rel_Hi;
            Bump_Conn_Recv (M, New_Bytes);
         end if;
         pragma Assert (S.Recv_Offset = Cur_High or else S.Recv_Offset = Rel_Hi);
         pragma Assert (if S.Recv_Offset > 0 then S.Rx_Buf_Slot > 0);
         if Chunk_End > S.Max_Recv_Seen then
            S.Max_Recv_Seen := Chunk_End;
         end if;
         pragma Assert (S.Recv_Base <= U64'Last - U64 (S.Recv_Offset));
         pragma
           Assert (S.Recv_Base + U64 (S.Recv_Offset) <= S.Recv_Max_Offset);
         pragma Assert (S.Send_Base <= U64'Last - U64 (S.Send_Offset));
         pragma
           Assert (S.Send_Base + U64 (S.Send_Offset) <= S.Send_Max_Offset);
         pragma Assert (S.Send_Next <= S.Send_Offset);
         pragma
           Assert
             (if S.Send_Offset > 0
              then
                S.Tx_Buf_Slot > 0
                and then S.Send_Offset <= Tx_Slot_Cap (S.Tx_Buf_Slot)
                and then S.Send_Head < Tx_Slot_Cap (S.Tx_Buf_Slot));

         Record_Interval (Tmp_Ranges, Rel_Lo, Rel_Hi, New_Cont);
         S.Recv_Ranges := Tmp_Ranges;
         if New_Cont > S.Recv_Offset then
            New_Cont := S.Recv_Offset;
         end if;
         S.Recv_Contig := New_Cont;

         if Is_Fin then
            S.Has_Fin_Offset := True;
            S.Fin_Offset := Chunk_End;
         end if;

         if S.Has_Fin_Offset
           and then S.Recv_Base + U64 (S.Recv_Contig) >= S.Fin_Offset
         then
            S.Fin_Received := True;
            if S.Fin_Sent or else S.Is_Uni then
               S.State := Closed;
            else
               S.State := Half_Closed_Remote;
            end if;
         end if;

         pragma Assert (Is_Valid_Stream (S));
         pragma
           Assert
             (for all I in Stream_Index => Is_Valid_Stream (M.Streams (I)));
         Store_Valid_Stream (M, Idx, S);
      end;

      Status := Ok;
   end Receive_Data;

   procedure Receive_Data_Direct
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Stream_ID  : VarInt_Value;
      Offset     : VarInt_Value;
      Data       : Byte_Array;
      Is_Fin     : Boolean;
      Idx        : out Stream_Index;
      Direct_Hit : out Boolean;
      Status     : out Status_Code;
      Is_Server  : Boolean := True)
   is
      SType     : constant U64 := Stream_ID mod 4;
      Base      : U64;
      Chunk_End : U64;
      St        : Status_Code;
   begin
      Direct_Hit := False;

      if Data'Length > 0
        and then Data'Length <= Max_Datagram_Size
        and then
          not ((Is_Server and then SType = Stream_Type_Server_Uni)
               or else (not Is_Server and then SType = Stream_Type_Client_Uni))
        and then Offset <= Max_VarInt - U64 (Data'Length)
      then
         Set_Stream_Error (M, Stream_Ok, Err_No_Error);
         Open_Peer_Stream (M, Pool, Stream_ID, Is_Server, Idx, St);
         if St /= Ok then
            Status := St;
            return;
         end if;
         pragma Assert (Is_Valid_Stream (M.Streams (Idx)));

         Base := M.Streams (Idx).Recv_Base;
         Chunk_End := Offset + U64 (Data'Length);

         if Offset = Base
           and then M.Streams (Idx).Recv_Offset = 0
           and then not M.Streams (Idx).Reset_Received
           and then not M.Streams (Idx).Fin_Delivered
           and then Chunk_End <= M.Streams (Idx).Recv_Max_Offset
           and then
             U64 (Data'Length) <= M.Conn_Max_Data_Recv - M.Conn_Data_Received
           and then
             (not M.Streams (Idx).Has_Fin_Offset
              or else
                (Chunk_End <= M.Streams (Idx).Fin_Offset
                 and then
                   (not Is_Fin
                    or else Chunk_End = M.Streams (Idx).Fin_Offset)))
           and then
             (not Is_Fin or else Chunk_End >= M.Streams (Idx).Max_Recv_Seen)
         then
            declare
               S             : Stream_Entry := M.Streams (Idx);
               Add_U64       : constant U64 := U64 (Data'Length);
               Old_Conn      : constant U64 := M.Conn_Data_Received;
               Need_Stm_Flow : Boolean := False;
            begin
               pragma Assert (Is_Valid_Stream (S));
               pragma Assert (Chunk_End <= S.Recv_Max_Offset);
               pragma Assert (S.Send_Base <= U64'Last - U64 (S.Send_Offset));
               pragma
                 Assert
                   (S.Send_Base + U64 (S.Send_Offset) <= S.Send_Max_Offset);
               pragma Assert (S.Send_Next <= S.Send_Offset);
               pragma
                 Assert
                   (if S.Send_Offset > 0
                    then
                      S.Tx_Buf_Slot > 0
                      and then S.Send_Offset <= Tx_Slot_Cap (S.Tx_Buf_Slot)
                      and then S.Send_Head < Tx_Slot_Cap (S.Tx_Buf_Slot));
               S.Recv_Base := Chunk_End;
               pragma Assert (S.Recv_Base <= S.Recv_Max_Offset);
               if Chunk_End > S.Max_Recv_Seen then
                  S.Max_Recv_Seen := Chunk_End;
               end if;

               if S.Recv_Max_Offset <= Max_VarInt - Add_U64 then
                  S.Recv_Max_Offset := S.Recv_Max_Offset + Add_U64;
                  if not Is_Fin
                    and then not S.Has_Fin_Offset
                    and then
                      (M.Default_Recv_Stream_Limit < 65_536
                       or else (Base / 65_536) /= (Chunk_End / 65_536))
                  then
                     S.Pending_Max_Stream_Data := True;
                     Need_Stm_Flow := True;
                  end if;
               end if;

               if Is_Fin then
                  S.Has_Fin_Offset := True;
                  S.Fin_Offset := Chunk_End;
                  S.Fin_Received := True;
                  S.Fin_Delivered := True;
                  if S.Fin_Sent or else S.Is_Uni then
                     S.State := Closed;
                  else
                     S.State := Half_Closed_Remote;
                  end if;
               elsif S.Has_Fin_Offset and then S.Recv_Base >= S.Fin_Offset then
                  S.Fin_Received := True;
                  S.Fin_Delivered := True;
                  if S.Fin_Sent or else S.Is_Uni then
                     S.State := Closed;
                  else
                     S.State := Half_Closed_Remote;
                  end if;
               end if;

               pragma Assert (S.Recv_Offset = 0 and then S.Recv_Contig = 0);
               pragma Assert (S.Recv_Base <= S.Recv_Max_Offset);
               pragma Assert (Is_Valid_Stream (S));
               Bump_Conn_Recv (M, Add_U64);
               Store_Valid_Stream (M, Idx, S);
               Update_Conn_Recv_Flow (M, Add_U64, Old_Conn, Need_Stm_Flow);
            end;
            Direct_Hit := True;
            Status := Ok;
            return;
         end if;
      end if;

      Receive_Data
        (M, Pool, Stream_ID, Offset, Data, Is_Fin, Idx, Status, Is_Server);
   end Receive_Data_Direct;

   procedure Pop_Contiguous_Rx_Into
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Idx        : Stream_Index;
      Max_Len    : Positive;
      Out_Offset : out VarInt_Value;
      Out_Buf    : in out Datagram_Buffer;
      Out_Len    : out Natural;
      Out_Fin    : out Boolean;
      Has_Data   : out Boolean)
   is
      S          : Stream_Entry := M.Streams (Idx);
      Avail      : constant Stream_Buf_Len := S.Recv_Contig;
      Take       : Natural;
      Rem_High   : Stream_Buf_Len;
      New_Cont   : Stream_Buf_Len;
      Tmp_Ranges : Interval_Array := S.Recv_Ranges;
   begin
      Out_Len := 0;
      Out_Fin := False;
      Has_Data := False;
      Out_Offset :=
        (if S.Recv_Base <= Max_VarInt then S.Recv_Base else Max_VarInt);
      pragma Assert (Is_Valid_Stream (S));

      if Avail = 0 then
         if S.Has_Fin_Offset
           and then not S.Fin_Delivered
           and then S.Recv_Base >= S.Fin_Offset
         then
            S.Fin_Delivered := True;
            pragma Assert (Is_Valid_Stream (S));
            Store_Valid_Stream (M, Idx, S);
            Out_Fin := True;
            Has_Data := True;
         end if;
         return;
      end if;

      Take := Natural'Min (Avail, Max_Len);
      if S.Rx_Buf_Slot <= Pool.Rx_High_Water then
         Read_Ring_Direct
           (Pool.Rx_Bufs (S.Rx_Buf_Slot), S.Recv_Head, 0, Out_Buf, 1, Take);
      end if;

      Rem_High := S.Recv_Offset - Take;
      pragma Assert (S.Recv_Base <= U64'Last - U64 (S.Recv_Offset));
      pragma Assert (S.Recv_Base + U64 (S.Recv_Offset) <= S.Recv_Max_Offset);
      pragma Assert (U64 (Take) + U64 (Rem_High) = U64 (S.Recv_Offset));
      pragma Assert (U64'Last - U64 (Rem_High) >= U64 (Take));
      pragma Assert (S.Recv_Base <= (U64'Last - U64 (Rem_High)) - U64 (Take));
      declare
         Old_Sum : constant U64 := S.Recv_Base + U64 (S.Recv_Offset);
         Old_Max : constant U64 := S.Recv_Max_Offset;
      begin
         pragma Assert (Old_Sum <= Old_Max);
         S.Recv_Head := Advance_Head (S.Recv_Head, Take);
         Slide_Intervals (Tmp_Ranges, Take);
         Record_Interval (Tmp_Ranges, 0, 0, New_Cont);
         S.Recv_Ranges := Tmp_Ranges;
         if New_Cont > Rem_High then
            New_Cont := Rem_High;
         end if;

         S.Recv_Base := S.Recv_Base + U64 (Take);
         S.Recv_Offset := Rem_High;
         S.Recv_Contig := New_Cont;
         if S.Recv_Offset = 0 and then S.Rx_Buf_Slot > 0 then
            Release_Rx_Slot (Pool, S.Rx_Buf_Slot);
            S.Rx_Buf_Slot := 0;
            S.Recv_Head := 0;
         end if;
         pragma Assert (S.Recv_Base + U64 (S.Recv_Offset) = Old_Sum);
         pragma Assert (S.Recv_Max_Offset = Old_Max);
      end;
      pragma Assert (S.Recv_Base <= U64'Last - U64 (S.Recv_Offset));
      pragma Assert (S.Recv_Base + U64 (S.Recv_Offset) <= S.Recv_Max_Offset);

      declare
         Old_Base      : constant U64 := S.Recv_Base - U64 (Take);
         Old_Conn      : constant U64 :=
           (if M.Conn_Data_Received >= U64 (Take)
            then M.Conn_Data_Received - U64 (Take)
            else 0);
         Need_Stm_Flow : Boolean := False;
      begin
         if S.Recv_Max_Offset <= Max_VarInt - U64 (Take) then
            S.Recv_Max_Offset := S.Recv_Max_Offset + U64 (Take);
            if not S.Has_Fin_Offset
              and then
                (M.Default_Recv_Stream_Limit < 65_536
                 or else (Old_Base / 65_536) /= (S.Recv_Base / 65_536))
            then
               S.Pending_Max_Stream_Data := True;
               Need_Stm_Flow := True;
            end if;
         end if;
         pragma
           Assert (S.Recv_Base + U64 (S.Recv_Offset) <= S.Recv_Max_Offset);
         pragma Assert (S.Send_Base <= U64'Last - U64 (S.Send_Offset));
         pragma
           Assert (S.Send_Base + U64 (S.Send_Offset) <= S.Send_Max_Offset);
         pragma Assert (S.Send_Next <= S.Send_Offset);

         if S.Has_Fin_Offset
           and then not S.Fin_Delivered
           and then S.Recv_Base >= S.Fin_Offset
         then
            S.Fin_Delivered := True;
            Out_Fin := True;
         end if;

         pragma Assert (Is_Valid_Stream (S));
         Store_Valid_Stream (M, Idx, S);
         Update_Conn_Recv_Flow (M, U64 (Take), Old_Conn, Need_Stm_Flow);
      end;

      Out_Len := Take;
      Has_Data := True;
   end Pop_Contiguous_Rx_Into;

   procedure Pop_Contiguous_Rx
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Idx        : Stream_Index;
      Out_Offset : out VarInt_Value;
      Out_Buf    : out Byte_Array;
      Out_Len    : out Natural;
      Out_Fin    : out Boolean;
      Has_Data   : out Boolean)
   is
      S          : Stream_Entry := M.Streams (Idx);
      Avail      : constant Stream_Buf_Len := S.Recv_Contig;
      Take       : Natural;
      Rem_High   : Stream_Buf_Len;
      New_Cont   : Stream_Buf_Len;
      Tmp_Ranges : Interval_Array := S.Recv_Ranges;
   begin
      Out_Len := 0;
      Out_Fin := False;
      Has_Data := False;
      Out_Offset :=
        (if S.Recv_Base <= Max_VarInt then S.Recv_Base else Max_VarInt);
      pragma Assert (Is_Valid_Stream (S));

      if Avail = 0 then
         Out_Buf := [others => 0];
         if S.Has_Fin_Offset
           and then not S.Fin_Delivered
           and then S.Recv_Base >= S.Fin_Offset
         then
            S.Fin_Delivered := True;
            pragma Assert (Is_Valid_Stream (S));
            Store_Valid_Stream (M, Idx, S);
            Out_Fin := True;
            Has_Data := True;
         end if;
         return;
      end if;

      Take := Natural'Min (Avail, Out_Buf'Length);
      if S.Rx_Buf_Slot <= Pool.Rx_High_Water then
         Read_Ring (Pool.Rx_Bufs (S.Rx_Buf_Slot), S.Recv_Head, 0, Out_Buf, Take);
      else
         Out_Buf := [others => 0];
      end if;

      Rem_High := S.Recv_Offset - Take;
      pragma Assert (S.Recv_Base <= U64'Last - U64 (S.Recv_Offset));
      pragma Assert (S.Recv_Base + U64 (S.Recv_Offset) <= S.Recv_Max_Offset);
      pragma Assert (U64 (Take) + U64 (Rem_High) = U64 (S.Recv_Offset));
      pragma Assert (U64'Last - U64 (Rem_High) >= U64 (Take));
      pragma Assert (S.Recv_Base <= (U64'Last - U64 (Rem_High)) - U64 (Take));
      declare
         Old_Sum : constant U64 := S.Recv_Base + U64 (S.Recv_Offset);
         Old_Max : constant U64 := S.Recv_Max_Offset;
      begin
         pragma Assert (Old_Sum <= Old_Max);
         S.Recv_Head := Advance_Head (S.Recv_Head, Take);
         Slide_Intervals (Tmp_Ranges, Take);
         Record_Interval (Tmp_Ranges, 0, 0, New_Cont);
         S.Recv_Ranges := Tmp_Ranges;
         if New_Cont > Rem_High then
            New_Cont := Rem_High;
         end if;

         S.Recv_Base := S.Recv_Base + U64 (Take);
         S.Recv_Offset := Rem_High;
         S.Recv_Contig := New_Cont;
         if S.Recv_Offset = 0 and then S.Rx_Buf_Slot > 0 then
            Release_Rx_Slot (Pool, S.Rx_Buf_Slot);
            S.Rx_Buf_Slot := 0;
            S.Recv_Head := 0;
         end if;
         pragma Assert (S.Recv_Base + U64 (S.Recv_Offset) = Old_Sum);
         pragma Assert (S.Recv_Max_Offset = Old_Max);
      end;
      pragma Assert (S.Recv_Base <= U64'Last - U64 (S.Recv_Offset));
      pragma Assert (S.Recv_Base + U64 (S.Recv_Offset) <= S.Recv_Max_Offset);

      declare
         Old_Base      : constant U64 := S.Recv_Base - U64 (Take);
         Old_Conn      : constant U64 :=
           (if M.Conn_Data_Received >= U64 (Take)
            then M.Conn_Data_Received - U64 (Take)
            else 0);
         Need_Stm_Flow : Boolean := False;
      begin
         if S.Recv_Max_Offset <= Max_VarInt - U64 (Take) then
            S.Recv_Max_Offset := S.Recv_Max_Offset + U64 (Take);
            if not S.Has_Fin_Offset
              and then
                (M.Default_Recv_Stream_Limit < 65_536
                 or else (Old_Base / 65_536) /= (S.Recv_Base / 65_536))
            then
               S.Pending_Max_Stream_Data := True;
               Need_Stm_Flow := True;
            end if;
         end if;
         pragma
           Assert (S.Recv_Base + U64 (S.Recv_Offset) <= S.Recv_Max_Offset);
         pragma Assert (S.Send_Base <= U64'Last - U64 (S.Send_Offset));
         pragma
           Assert (S.Send_Base + U64 (S.Send_Offset) <= S.Send_Max_Offset);
         pragma Assert (S.Send_Next <= S.Send_Offset);

         if S.Has_Fin_Offset
           and then not S.Fin_Delivered
           and then S.Recv_Base >= S.Fin_Offset
         then
            S.Fin_Delivered := True;
            Out_Fin := True;
         end if;

         pragma Assert (Is_Valid_Stream (S));
         Store_Valid_Stream (M, Idx, S);
         Update_Conn_Recv_Flow (M, U64 (Take), Old_Conn, Need_Stm_Flow);
      end;

      Out_Len := Take;
      Has_Data := True;
   end Pop_Contiguous_Rx;

   procedure Queue_Retransmit
     (M         : in out Stream_Manager;
      Stream_ID : VarInt_Value;
      Offset    : VarInt_Value;
      Length    : Natural;
      Is_Fin    : Boolean) is
   begin
      if Length = 0 and then not Is_Fin then
         return;
      end if;

      for I in Retx_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if M.Retx (I).Active and then M.Retx (I).Stream_ID = Stream_ID then
            if M.Retx (I).Offset = Offset and then M.Retx (I).Length = Length then
               if Is_Fin then
                  M.Retx (I).Is_Fin := True;
               end if;
               M.Has_Active_Retx_Flag := True;
               return;
            end if;
            --  Coalesce adjacent sequential lost slices into a single Retx_Entry
            if Length > 0
              and then M.Retx (I).Length <= Stream_Buffer_Size
              and then Length <= Stream_Buffer_Size - M.Retx (I).Length
              and then M.Retx (I).Offset <= Max_VarInt - U64 (M.Retx (I).Length)
              and then M.Retx (I).Offset + U64 (M.Retx (I).Length) = Offset
            then
               M.Retx (I).Length := M.Retx (I).Length + Length;
               if Is_Fin then
                  M.Retx (I).Is_Fin := True;
               end if;
               M.Has_Active_Retx_Flag := True;
               return;
            end if;
         end if;
      end loop;

      for I in Retx_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if not M.Retx (I).Active then
            M.Retx (I) :=
              (Active    => True,
               Stream_ID => Stream_ID,
               Offset    => Offset,
               Length    => Length,
               Is_Fin    => Is_Fin);
            M.Has_Active_Retx_Flag := True;
            return;
         end if;
      end loop;
   end Queue_Retransmit;

   function Has_Pending_Tx (M : Stream_Manager) return Boolean is
   begin
      if M.Has_Active_Retx_Flag then
         for R in Retx_Index loop
            pragma Loop_Invariant (True);
            if M.Retx (R).Active then
               return True;
            end if;
         end loop;
      end if;
      if M.Active_Count = 0 then
         return False;
      end if;
      for I in Stream_Index loop
         pragma Loop_Invariant (True);
         if M.Streams (I).State /= Unused
           and then
             (M.Streams (I).Send_Next < M.Streams (I).Send_Offset
              or else
                (M.Streams (I).Fin_Sent
                 and then not M.Streams (I).Fin_Dispatched))
         then
            return True;
         end if;
      end loop;
      return False;
   end Has_Pending_Tx;

   function Has_Pending_Rx (M : Stream_Manager) return Boolean is
   begin
      if M.Active_Count = 0 then
         return False;
      end if;
      for I in Stream_Index loop
         pragma Loop_Invariant (True);
         if M.Streams (I).State /= Unused
           and then
             (M.Streams (I).Recv_Contig > 0
              or else
                (M.Streams (I).Has_Fin_Offset
                 and then not M.Streams (I).Fin_Delivered
                 and then M.Streams (I).Recv_Base >= M.Streams (I).Fin_Offset))
         then
            return True;
         end if;
      end loop;
      return False;
   end Has_Pending_Rx;

   procedure Check_Reserve_Echo_Tx
     (M                  : Stream_Manager;
      Pool               : Stream_Buf_Pool;
      Stream_ID          : VarInt_Value;
      Data_Len           : Natural;
      Reserved_Small     : in out Natural;
      Reserved_Large     : in out Natural;
      Allowed            : out Boolean;
      Pending_For_Stream : Natural := 0;
      Pending_Conn_Tx    : Natural := 0)
   is
      Found      : Boolean;
      Idx        : Stream_Index;
      Need       : Natural;
      Conn_Avail : U64;
      Pend_U64   : constant U64 := U64 (Pending_Conn_Tx);
      Need_U64   : U64;
   begin
      --  Unidirectional peer streams never require server TX echo buffers.
      if (Stream_ID mod 4) >= 2 then
         Allowed := True;
         return;
      end if;

      Need :=
        (if Data_Len <= Stream_Buffer_Size - 11
         then Data_Len + 11
         else Stream_Buffer_Size);
      Need_U64 := U64 (Need);
      if M.Conn_Max_Data_Send < M.Conn_Data_Sent then
         Allowed := False;
         return;
      end if;
      Conn_Avail := M.Conn_Max_Data_Send - M.Conn_Data_Sent;
      if Pend_U64 > Conn_Avail or else Need_U64 > Conn_Avail - Pend_U64 then
         Allowed := False;
         return;
      end if;

      Find_Stream (M, Stream_ID, Found, Idx);

      if Found then
         declare
            Cur_Off : constant Stream_Buf_Len := M.Streams (Idx).Send_Offset;
            Eff_Off : Stream_Buf_Len;
            New_Off : Stream_Buf_Len;
         begin
            if Pending_For_Stream > Stream_Buffer_Size - Cur_Off then
               Allowed := False;
               return;
            end if;
            Eff_Off := Cur_Off + Pending_For_Stream;
            if Eff_Off > Stream_Buffer_Size - Need then
               Allowed := False;
               return;
            end if;
            New_Off := Eff_Off + Need;
            if M.Streams (Idx).Send_Base > U64'Last - U64 (New_Off)
              or else M.Streams (Idx).Send_Base + U64 (New_Off) >
                      M.Streams (Idx).Send_Max_Offset
            then
               Allowed := False;
               return;
            end if;

            if M.Streams (Idx).Tx_Buf_Slot > 0 then
               if Is_Small_Tx_Slot (M.Streams (Idx).Tx_Buf_Slot)
                 and then New_Off > Small_Tx_Buf_Size
               then
                  if Eff_Off > Small_Tx_Buf_Size then
                     Allowed := True;
                  elsif Tx_Large_Free (Pool) > Reserved_Large then
                     if Reserved_Large < Natural'Last then
                        Reserved_Large := Reserved_Large + 1;
                     end if;
                     Allowed := True;
                  else
                     Allowed := False;
                  end if;
               else
                  Allowed := True;
               end if;
               return;
            elsif Eff_Off > 0 then
               if New_Off <= Small_Tx_Buf_Size
                 or else Eff_Off > Small_Tx_Buf_Size
               then
                  Allowed := True;
               elsif Tx_Large_Free (Pool) > Reserved_Large then
                  if Reserved_Large < Natural'Last then
                     Reserved_Large := Reserved_Large + 1;
                  end if;
                  Allowed := True;
               else
                  Allowed := False;
               end if;
               return;
            end if;
         end;
      end if;

      if Need <= Small_Tx_Buf_Size then
         if Tx_Small_Free (Pool) > Reserved_Small then
            if Reserved_Small < Natural'Last then
               Reserved_Small := Reserved_Small + 1;
            end if;
            Allowed := True;
         elsif Tx_Large_Free (Pool) > Reserved_Large then
            if Reserved_Large < Natural'Last then
               Reserved_Large := Reserved_Large + 1;
            end if;
            Allowed := True;
         else
            Allowed := False;
         end if;
      else
         if Tx_Large_Free (Pool) > Reserved_Large then
            if Reserved_Large < Natural'Last then
               Reserved_Large := Reserved_Large + 1;
            end if;
            Allowed := True;
         else
            Allowed := False;
         end if;
      end if;
   end Check_Reserve_Echo_Tx;

   function Can_Queue_Echo_Slot
     (M                  : Stream_Manager;
      Pool               : Stream_Buf_Pool;
      Idx                : Stream_Index;
      Add_Len            : Natural;
      Pending_For_Stream : Natural := 0;
      Pending_Conn_Tx    : Natural := 0;
      Reserved_Small     : Natural := 0;
      Reserved_Large     : Natural := 0) return Boolean
   is
      S          : Stream_Entry renames M.Streams (Idx);
      Need       : Natural;
      Conn_Avail : U64;
   begin
      if S.Is_Uni or else S.Fin_Sent or else S.Reset_Sent then
         return True;
      end if;
      Need :=
        (if Add_Len <= Stream_Buffer_Size - 11
         then Add_Len + 11
         else Stream_Buffer_Size);
      if Pending_For_Stream > Stream_Buffer_Size - S.Send_Offset then
         return False;
      end if;
      declare
         Eff_Off : constant Stream_Buf_Len :=
           S.Send_Offset + Pending_For_Stream;
         New_Off : Stream_Buf_Len;
      begin
         if Eff_Off > Stream_Buffer_Size - Need then
            return False;
         end if;
         New_Off := Eff_Off + Need;
         if M.Conn_Max_Data_Send < M.Conn_Data_Sent then
            return False;
         end if;
         Conn_Avail := M.Conn_Max_Data_Send - M.Conn_Data_Sent;
         if U64 (Pending_Conn_Tx) > Conn_Avail
           or else U64 (Need) > Conn_Avail - U64 (Pending_Conn_Tx)
         then
            return False;
         end if;
         if S.Send_Base > U64'Last - U64 (New_Off)
           or else S.Send_Base + U64 (New_Off) > S.Send_Max_Offset
         then
            return False;
         end if;
         if S.Tx_Buf_Slot = 0 and then Eff_Off = 0 then
            if New_Off <= Small_Tx_Buf_Size then
               return Tx_Small_Free (Pool) > Reserved_Small
                 or else Tx_Large_Free (Pool) > Reserved_Large;
            else
               return Tx_Large_Free (Pool) > Reserved_Large;
            end if;
         elsif S.Tx_Buf_Slot = 0 then
            --  Eff_Off > 0: small slot already reserved for this stream in packet.
            if New_Off <= Small_Tx_Buf_Size or else Eff_Off > Small_Tx_Buf_Size then
               return True;
            else
               return Tx_Large_Free (Pool) > Reserved_Large;
            end if;
         elsif Is_Small_Tx_Slot (S.Tx_Buf_Slot)
           and then New_Off > Small_Tx_Buf_Size
         then
            if Eff_Off > Small_Tx_Buf_Size then
               return True;
            else
               return Tx_Large_Free (Pool) > Reserved_Large;
            end if;
         else
            return True;
         end if;
      end;
   end Can_Queue_Echo_Slot;

   procedure Pop_Retx_Slice
     (Retx          : in out Retx_Array;
      Streams       : Stream_Array;
      Pool          : Stream_Buf_Pool;
      Max_Payload   : Positive;
      Found         : out Boolean;
      Stream_ID     : out VarInt_Value;
      Stream_Offset : out VarInt_Value;
      Out_Buf       : out Byte_Array;
      Out_Len       : out Natural;
      Is_Fin        : out Boolean)
   with
     Pre  =>
       Is_Valid_Pool (Pool)
       and then Max_Payload <= Max_Datagram_Size
       and then Out_Buf'First = 1
       and then Out_Buf'Length >= Max_Payload
       and then (for all I in Stream_Index => Is_Valid_Stream (Streams (I))),
     Post => (if Found then Out_Len <= Max_Payload else Out_Len = 0)
   is
      S_Found : Boolean;
      S_Idx   : Stream_Index;
   begin
      Found := False;
      Stream_ID := 0;
      Stream_Offset := 0;
      Out_Buf := [others => 0];
      Out_Len := 0;
      Is_Fin := False;

      for R in Retx_Index loop
         pragma Loop_Invariant (not Found);
         if Retx (R).Active then
            declare
               Ent : constant Retx_Entry := Retx (R);
            begin
               S_Found := False;
               S_Idx := Stream_Index'First;
               for I in Stream_Index loop
                  pragma Loop_Invariant (not S_Found);
                  if Streams (I).State /= Unused
                    and then Streams (I).ID = Ent.Stream_ID
                  then
                     S_Found := True;
                     S_Idx := I;
                     exit;
                  end if;
               end loop;
               if not S_Found then
                  if Ent.Length = 0 and then Ent.Is_Fin then
                     Stream_ID     := Ent.Stream_ID;
                     Stream_Offset := Ent.Offset;
                     Out_Len       := 0;
                     Is_Fin        := True;
                     Retx (R)      := Empty_Retx;
                     Found         := True;
                     return;
                  else
                     Retx (R) := Empty_Retx;
                  end if;
               else
                  declare
                     Base    : constant U64 := Streams (S_Idx).Send_Base;
                     Buf_Len : constant Stream_Buf_Len :=
                       Streams (S_Idx).Send_Offset;
                     End_Off : constant U64 := Ent.Offset + U64 (Ent.Length);
                  begin
                     if End_Off < Base
                       or else (End_Off = Base and then not Ent.Is_Fin)
                     then
                        Retx (R) := Empty_Retx;
                     else
                        declare
                           Start_Off : constant U64 :=
                             U64'Max (Ent.Offset, Base);
                           Rel_Start : Natural;
                           Avail_Len : Natural;
                           Take      : Natural;
                        begin
                           if Start_Off - Base <= U64 (Buf_Len) then
                              Rel_Start := Natural (Start_Off - Base);
                              Avail_Len :=
                                Natural
                                  (U64'Min
                                     (End_Off - Start_Off,
                                      U64 (Buf_Len - Rel_Start)));
                              Take := Natural'Min (Avail_Len, Max_Payload);
                              if Take > 0 then
                                 pragma Assert
                                   (Streams (S_Idx).Send_Offset
                                    <= Tx_Slot_Cap (Streams (S_Idx).Tx_Buf_Slot)
                                    and then Take <= Buf_Len - Rel_Start);
                                 Read_Tx_Slot
                                   (Pool,
                                    Streams (S_Idx).Tx_Buf_Slot,
                                    Streams (S_Idx).Send_Head,
                                    Rel_Start,
                                    Out_Buf,
                                    Take);
                              end if;

                              Stream_ID := Ent.Stream_ID;
                              Stream_Offset :=
                                (if Start_Off <= Max_VarInt
                                 then Start_Off
                                 else Max_VarInt);
                              Out_Len := Take;

                              if Take < Avail_Len then
                                 Retx (R).Offset :=
                                   (if Start_Off + U64 (Take) <= Max_VarInt
                                    then Start_Off + U64 (Take)
                                    else Max_VarInt);
                                 Retx (R).Length := Avail_Len - Take;
                                 Is_Fin := False;
                              else
                                 Is_Fin := Ent.Is_Fin;
                                 Retx (R) := Empty_Retx;
                              end if;
                              Found := True;
                              return;
                           else
                              Retx (R) := Empty_Retx;
                           end if;
                        end;
                     end if;
                  end;
               end if;
            end;
         end if;
      end loop;
   end Pop_Retx_Slice;

   --  RFC 9218 Extensible Priority stream selector:
   --  Picks the active stream with pending TX bytes/FIN having the lowest Urgency (0..7).
   --  Among equal-urgency streams, scans cyclically starting after Last_Sched_Idx so
   --  incremental streams interleave fairly round-robin, while non-incremental streams
   --  keep strict lowest-urgency ordering.
   procedure Pick_Next_Tx_Stream
     (M        : Stream_Manager;
      Found    : out Boolean;
      Best_Idx : out Stream_Index)
   with
     Pre  => Is_Valid_Manager (M),
     Post => (if Found then
                M.Streams (Best_Idx).State /= Unused
                and then
                  ((M.Streams (Best_Idx).Send_Offset - M.Streams (Best_Idx).Send_Next) > 0
                   or else
                     (M.Streams (Best_Idx).Fin_Sent
                      and then not M.Streams (Best_Idx).Fin_Dispatched)))
   is
      Best_Urg : Natural := 8;
      Start_I  : constant Stream_Index :=
        (if M.Last_Sched_Idx < Max_Streams then M.Last_Sched_Idx + 1 else 1);
      Idx      : Stream_Index;
   begin
      Found    := False;
      Best_Idx := 1;
      for Step in 0 .. Max_Streams - 1 loop
         pragma Loop_Invariant
           (if Found then
              M.Streams (Best_Idx).State /= Unused
              and then
                ((M.Streams (Best_Idx).Send_Offset - M.Streams (Best_Idx).Send_Next) > 0
                 or else
                   (M.Streams (Best_Idx).Fin_Sent
                    and then not M.Streams (Best_Idx).Fin_Dispatched)));
         Idx := Stream_Index (((Start_I - 1 + Step) mod Max_Streams) + 1);
         if M.Streams (Idx).State /= Unused then
            declare
               Unsent : constant Natural :=
                 M.Streams (Idx).Send_Offset - M.Streams (Idx).Send_Next;
            begin
               if Unsent > 0
                 or else (M.Streams (Idx).Fin_Sent and then not M.Streams (Idx).Fin_Dispatched)
               then
                  if (not Found)
                    or else M.Streams (Idx).Urgency < Best_Urg
                    or else
                      (M.Streams (Idx).Urgency = Best_Urg
                       and then not M.Streams (Idx).Incremental
                       and then
                         (M.Streams (Best_Idx).Incremental
                          or else Idx < Best_Idx))
                  then
                     Found    := True;
                     Best_Idx := Idx;
                     Best_Urg := M.Streams (Idx).Urgency;
                  end if;
               end if;
            end;
         end if;
      end loop;
   end Pick_Next_Tx_Stream;

   procedure Encode_Next_Tx_Into_Frame
     (M             : in out Stream_Manager;
      Pool          : Stream_Buf_Pool;
      Max_Total     : Positive;
      Frame_Buf     : in out Datagram_Buffer;
      Pos           : in out Positive;
      Found         : out Boolean;
      Stream_ID     : out VarInt_Value;
      Stream_Offset : out VarInt_Value;
      Out_Len       : out Natural;
      Is_Fin        : out Boolean) is
   begin
      Found := False;
      Stream_ID := 0;
      Stream_Offset := 0;
      Out_Len := 0;
      Is_Fin := False;

      if M.Has_Active_Retx_Flag then
         declare
            Max_P : constant Positive :=
              Positive'Max (1, (if Max_Total > 20 then Max_Total - 20 else 1));
            Tmp   : Byte_Array (1 .. Max_P);
            Tmp_L : Natural;
            SID   : VarInt_Value;
            SOff  : VarInt_Value;
            Fin_R : Boolean;
            Fnd_R : Boolean;
            W     : Natural;
            St    : Status_Code;
         begin
            Pop_Retx_Slice
              (M.Retx,
               M.Streams,
               Pool,
               Max_P,
               Fnd_R,
               SID,
               SOff,
               Tmp,
               Tmp_L,
               Fin_R);
            if not Fnd_R then
               M.Has_Active_Retx_Flag := False;
            elsif Sparquic.Frame.Stream_Encoded_Size (SID, SOff, Tmp_L)
              <= Max_Total
            then
               Sparquic.Frame.Encode_Stream
                 (SID, SOff, Fin_R, Tmp (1 .. Tmp_L), Frame_Buf, Pos, W, St);
               if St = Ok and then W >= 2 and then W <= Max_Total then
                  Pos := Pos + W;
                  Stream_ID := SID;
                  Stream_Offset := SOff;
                  Out_Len := Tmp_L;
                  Is_Fin := Fin_R;
                  Found := True;
                  pragma Assert (Is_Valid_Manager (M));
                  return;
               end if;
            end if;
         end;
      end if;

      declare
         P_Found : Boolean;
         P_Idx   : Stream_Index;
         Start_I : Stream_Index;
         I       : Stream_Index;
      begin
         Pick_Next_Tx_Stream (M, P_Found, P_Idx);
         if not P_Found then
            return;
         end if;
         Start_I := P_Idx;

         for Step in 0 .. Max_Streams - 1 loop
            pragma Loop_Invariant (Is_Valid_Manager (M));
            pragma Loop_Invariant (Pos <= Max_Datagram_Size - 32);
            I := Stream_Index (((Start_I - 1 + Step) mod Max_Streams) + 1);
            if M.Streams (I).State /= Unused then
               declare
                  S        : Stream_Entry := M.Streams (I);
                  Unsent   : constant Natural := S.Send_Offset - S.Send_Next;
                  Abs_Off  : constant U64 := S.Send_Base + U64 (S.Send_Next);
                  Safe_Off : constant VarInt_Value :=
                    (if Abs_Off <= Max_VarInt then Abs_Off else Max_VarInt);
                  Hdr_Max  : constant Positive :=
                    Sparquic.Frame.Stream_Header_Size (S.ID, Safe_Off, Max_Total);
                  Take     : Natural;
                  Hdr_W    : Natural;
                  St       : Status_Code;
                  Fin_Now  : Boolean;
               begin
                  if (Unsent > 0
                      or else (S.Fin_Sent and then not S.Fin_Dispatched))
                    and then Hdr_Max <= Max_Total
                  then
                     pragma Assert (Is_Valid_Stream (S));
                     Take := Natural'Min (Unsent, Max_Total - Hdr_Max);
                     if S.Send_Next + Take = S.Send_Offset and then S.Fin_Sent
                     then
                        Fin_Now := True;
                     else
                        Fin_Now := False;
                     end if;
                     if (Take > 0 or else Fin_Now)
                       and then
                         Sparquic.Frame.Stream_Header_Size (S.ID, Safe_Off, Take)
                         <= Max_Total - Take
                     then
                        Sparquic.Frame.Encode_Stream_Header
                          (Stream_ID     => S.ID,
                           Stream_Offset => Safe_Off,
                           Is_Fin        => Fin_Now,
                           Payload_Len   => Take,
                           Buf           => Frame_Buf,
                           Offset        => Pos,
                           Written       => Hdr_W,
                           Status        => St);
                        if St = Ok
                          and then Hdr_W >= 2
                          and then Hdr_W <= Max_Total - Take
                        then
                           if Take > 0 then
                              Read_Tx_Slot_Direct
                                (Pool,
                                 S.Tx_Buf_Slot,
                                 S.Send_Head,
                                 S.Send_Next,
                                 Frame_Buf,
                                 Pos + Hdr_W,
                                 Take);
                           end if;
                           S.Send_Next := S.Send_Next + Take;
                           if Fin_Now then
                              S.Fin_Dispatched := True;
                           end if;
                           pragma Assert (Is_Valid_Stream (S));
                           Store_Valid_Stream (M, I, S);
                           M.Last_Sched_Idx := I;
                           Pos := Pos + Hdr_W + Take;
                           Stream_ID := S.ID;
                           Stream_Offset := Safe_Off;
                           Out_Len := Take;
                           Is_Fin := Fin_Now;
                           Found := True;
                           return;
                        end if;
                     end if;
                  end if;
               end;
            end if;
         end loop;
      end;
   end Encode_Next_Tx_Into_Frame;

   procedure Next_Tx_Frame
     (M             : in out Stream_Manager;
      Pool          : Stream_Buf_Pool;
      Max_Payload   : Positive;
      Found         : out Boolean;
      Stream_ID     : out VarInt_Value;
      Stream_Offset : out VarInt_Value;
      Out_Buf       : out Byte_Array;
      Out_Len       : out Natural;
      Is_Fin        : out Boolean) is
   begin
      Found := False;
      Stream_ID := 0;
      Stream_Offset := 0;
      Out_Len := 0;
      Is_Fin := False;

      --  1. Priority: drain pending lost slices only if Retx queue is non-empty
      if (for some R in Retx_Index => M.Retx (R).Active) then
         Pop_Retx_Slice
           (M.Retx,
            M.Streams,
            Pool,
            Max_Payload,
            Found,
            Stream_ID,
            Stream_Offset,
            Out_Buf,
            Out_Len,
            Is_Fin);
         if Found then
            pragma Assert (Is_Valid_Manager (M));
            return;
         end if;
      end if;

      --  2. Drain unsent stream data using RFC 9218 priority + incremental round-robin
      declare
         P_Found : Boolean;
         I       : Stream_Index;
      begin
         Pick_Next_Tx_Stream (M, P_Found, I);
         if P_Found then
            declare
               S       : Stream_Entry := M.Streams (I);
               Unsent  : constant Natural := S.Send_Offset - S.Send_Next;
               Take    : Natural;
               Abs_Off : constant U64 := S.Send_Base + U64 (S.Send_Next);
            begin
               pragma Assert (Is_Valid_Stream (S));
               Take := Natural'Min (Unsent, Max_Payload);
               if Take > 0 then
                  Read_Tx_Slot
                    (Pool,
                     S.Tx_Buf_Slot,
                     S.Send_Head,
                     S.Send_Next,
                     Out_Buf,
                     Take);
               else
                  Out_Buf := [others => 0];
               end if;

               S.Send_Next := S.Send_Next + Take;
               pragma Assert (S.Send_Next <= S.Send_Offset);
               if S.Send_Next = S.Send_Offset and then S.Fin_Sent then
                  Is_Fin := True;
                  S.Fin_Dispatched := True;
               else
                  Is_Fin := False;
               end if;

               pragma Assert (Is_Valid_Stream (S));
               Store_Valid_Stream (M, I, S);
               M.Last_Sched_Idx := I;
               Stream_ID := S.ID;
               Stream_Offset :=
                 (if Abs_Off <= Max_VarInt then Abs_Off else Max_VarInt);
               Out_Len := Take;
               Found := True;
               return;
            end;
         end if;
      end;

      Out_Buf := [others => 0];
   end Next_Tx_Frame;

   procedure Clear_Matching_Retx
     (Retx      : in out Retx_Array;
      Stream_ID : VarInt_Value;
      Offset    : VarInt_Value;
      Length    : Natural;
      Is_Fin    : Boolean) is
   begin
      if (for all R in Retx_Index => not Retx (R).Active) then
         return;
      end if;
      for R in Retx_Index loop
         pragma Loop_Invariant (True);
         if Retx (R).Active
           and then Retx (R).Stream_ID = Stream_ID
           and then Retx (R).Offset >= Offset
           and then
             Retx (R).Offset + U64 (Retx (R).Length) <= Offset + U64 (Length)
           and then (not Retx (R).Is_Fin or else Is_Fin)
         then
            Retx (R) := Empty_Retx;
         end if;
      end loop;
   end Clear_Matching_Retx;

   procedure Mark_Tx_Acked
     (M         : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Stream_ID : VarInt_Value;
      Offset    : VarInt_Value;
      Length    : Natural;
      Is_Fin    : Boolean := False)
   is
      Found    : Boolean;
      Idx      : Stream_Index;
      Base     : U64;
      End_Off  : U64;
      Rel_Lo   : Stream_Buf_Len;
      Rel_Hi   : Stream_Buf_Len;
      Contig   : Stream_Buf_Len;
      Slide_By : Stream_Buf_Len;
      Rem_Len  : Stream_Buf_Len;
   begin
      Clear_Matching_Retx (M.Retx, Stream_ID, Offset, Length, Is_Fin);
      pragma Assert (Is_Valid_Manager (M));

      Find_Stream (M, Stream_ID, Found, Idx);
      if not Found then
         return;
      end if;

      Base := M.Streams (Idx).Send_Base;
      End_Off := Offset + U64 (Length);
      if End_Off <= Base or else Length = 0 then
         return;
      end if;

      Rel_Lo :=
        (if Offset <= Base
         then 0
         elsif Offset - Base <= U64 (M.Streams (Idx).Send_Offset)
         then Natural (Offset - Base)
         else M.Streams (Idx).Send_Offset);
      Rel_Hi :=
        (if End_Off - Base <= U64 (M.Streams (Idx).Send_Offset)
         then Natural (End_Off - Base)
         else M.Streams (Idx).Send_Offset);

      if Rel_Hi <= Rel_Lo then
         return;
      end if;

      declare
         S          : Stream_Entry := M.Streams (Idx);
         Tmp_Ranges : Interval_Array := S.Acked_Ranges;
         Old_End    : constant U64 := S.Send_Base + U64 (S.Send_Offset);
      begin
         pragma Assert (S.State /= Unused);
         pragma Assert (Is_Valid_Stream (S));
         pragma Assert (S.Send_Base <= U64'Last - U64 (S.Send_Offset));
         pragma Assert (S.Send_Base + U64 (S.Send_Offset) <= S.Send_Max_Offset);
         pragma Assert (Old_End <= S.Send_Max_Offset);
         Record_Interval (Tmp_Ranges, Rel_Lo, Rel_Hi, Contig);
         Slide_By := Natural'Min (Contig, S.Send_Next);
         if Slide_By > 0 then
            Rem_Len := S.Send_Offset - Slide_By;
            pragma Assert (S.Send_Base <= U64'Last - U64 (S.Send_Offset));
            pragma
              Assert (U64 (Slide_By) + U64 (Rem_Len) = U64 (S.Send_Offset));
            pragma Assert (U64'Last - U64 (Rem_Len) >= U64 (Slide_By));
            pragma
              Assert
                (S.Send_Base <= (U64'Last - U64 (Rem_Len)) - U64 (Slide_By));
            S.Send_Head :=
              Advance_Head_Cap
                (S.Send_Head, Slide_By, Tx_Slot_Cap (S.Tx_Buf_Slot));
            Slide_Intervals (Tmp_Ranges, Slide_By);
            S.Send_Base := S.Send_Base + U64 (Slide_By);
            S.Send_Offset := Rem_Len;
            S.Send_Next := S.Send_Next - Slide_By;
            if S.Send_Offset = 0 and then S.Tx_Buf_Slot > 0 then
               Release_Tx_Slot (Pool, S.Tx_Buf_Slot);
               S.Tx_Buf_Slot := 0;
               S.Send_Head := 0;
            end if;
            pragma Assert (S.Send_Base <= U64'Last - U64 (S.Send_Offset));
            pragma Assert (S.Send_Base + U64 (S.Send_Offset) = Old_End);
            pragma
              Assert (S.Send_Base + U64 (S.Send_Offset) <= S.Send_Max_Offset);
         end if;
         S.Acked_Ranges := Tmp_Ranges;
         pragma Assert (Is_Valid_Stream (S));
         pragma
           Assert
             (for all I in Stream_Index => Is_Valid_Stream (M.Streams (I)));
         Store_Valid_Stream (M, Idx, S);
      end;
   end Mark_Tx_Acked;

   procedure Update_Max_Data (M : in out Stream_Manager; New_Limit : U64) is
   begin
      if New_Limit > M.Conn_Max_Data_Send then
         M.Conn_Max_Data_Send := New_Limit;
      end if;
   end Update_Max_Data;

   procedure Update_Max_Stream_Data
     (M : in out Stream_Manager; Idx : Stream_Index; New_Limit : U64) is
   begin
      if New_Limit > M.Streams (Idx).Send_Max_Offset then
         M.Streams (Idx).Send_Max_Offset := New_Limit;
      end if;
      pragma Assert (Is_Valid_Stream (M.Streams (Idx)));
   end Update_Max_Stream_Data;

   procedure Configure_Limits
     (M                 : in out Stream_Manager;
      Conn_Send_Limit   : U64;
      Conn_Recv_Limit   : U64;
      Recv_Stream_Limit : U64;
      Send_Bidi_Limit   : U64;
      Send_Uni_Limit    : U64;
      Recv_Max_Bidi     : U64;
      Recv_Max_Uni      : U64;
      Send_Max_Bidi     : U64;
      Send_Max_Uni      : U64) is
   begin
      M.Conn_Max_Data_Send := Conn_Send_Limit;
      M.Conn_Max_Data_Recv := Conn_Recv_Limit;
      M.Default_Stream_Limit := Send_Bidi_Limit;
      M.Default_Recv_Stream_Limit := Recv_Stream_Limit;
      M.Default_Send_Bidi_Limit := Send_Bidi_Limit;
      M.Default_Send_Uni_Limit := Send_Uni_Limit;
      M.Recv_Max_Streams_Bidi := Recv_Max_Bidi;
      M.Recv_Max_Streams_Uni := Recv_Max_Uni;
      M.Send_Max_Streams_Bidi := Send_Max_Bidi;
      M.Send_Max_Streams_Uni := Send_Max_Uni;
   end Configure_Limits;

   procedure Bump_Local_Stream_Count
     (M : in out Stream_Manager; Is_Uni : Boolean)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M) and then M.Streams = M'Old.Streams
   is
   begin
      if Is_Uni then
         if M.Next_Local_Uni_Count < Protocol_Max_Streams then
            M.Next_Local_Uni_Count := M.Next_Local_Uni_Count + 1;
         end if;
      else
         if M.Next_Local_Bidi_Count < Protocol_Max_Streams then
            M.Next_Local_Bidi_Count := M.Next_Local_Bidi_Count + 1;
         end if;
      end if;
   end Bump_Local_Stream_Count;

   procedure Open_Local_Stream
     (M         : in out Stream_Manager;
      Pool      : in out Stream_Buf_Pool;
      Is_Uni    : Boolean;
      Is_Server : Boolean;
      Stream_ID : out VarInt_Value;
      Idx       : out Stream_Index;
      Status    : out Status_Code)
   is
      Cur_Count : constant U64 :=
        (if Is_Uni then M.Next_Local_Uni_Count else M.Next_Local_Bidi_Count);
      Max_Allow : constant U64 :=
        (if Is_Uni then M.Send_Max_Streams_Uni else M.Send_Max_Streams_Bidi);
      SType     : constant U64 :=
        (if Is_Server
         then
           (if Is_Uni then Stream_Type_Server_Uni else Stream_Type_Server_Bidi)
         else
           (if Is_Uni
            then Stream_Type_Client_Uni
            else Stream_Type_Client_Bidi));
      Cand_ID   : VarInt_Value;
   begin
      Set_Stream_Error (M, Stream_Ok, Err_No_Error);
      Idx := Stream_Index'First;
      Stream_ID := SType;

      if Cur_Count >= Max_Allow or else Cur_Count >= Protocol_Max_Streams then
         Set_Stream_Error (M, Stream_Err_Limit, Err_Stream_Limit_Error);
         Status := Table_Full;
         return;
      end if;

      Cand_ID := Cur_Count * 4 + SType;
      Open_Stream_Slot
        (M, Pool, Cand_ID, Is_Local => True, Idx => Idx, Status => Status);
      if Status = Ok then
         Stream_ID := Cand_ID;
         Bump_Local_Stream_Count (M, Is_Uni);
      end if;
   end Open_Local_Stream;

   procedure Update_Max_Streams
     (M : in out Stream_Manager; Is_Bidi : Boolean; New_Max : U64) is
   begin
      if Is_Bidi then
         if New_Max > M.Send_Max_Streams_Bidi then
            M.Send_Max_Streams_Bidi := New_Max;
         end if;
      else
         if New_Max > M.Send_Max_Streams_Uni then
            M.Send_Max_Streams_Uni := New_Max;
         end if;
      end if;
   end Update_Max_Streams;

   procedure Update_Max_Stream_Data_By_ID
     (M         : in out Stream_Manager;
      Stream_ID : VarInt_Value;
      New_Limit : U64;
      Is_Server : Boolean;
      Status    : out Status_Code)
   is
      SType      : constant U64 := Stream_ID mod 4;
      Count_Num  : constant U64 := Stream_ID / 4;
      Peer_Uni   : constant Boolean :=
        (Is_Server and then SType = Stream_Type_Client_Uni)
        or else (not Is_Server and then SType = Stream_Type_Server_Uni);
      Local_Bidi : constant Boolean :=
        (Is_Server and then SType = Stream_Type_Server_Bidi)
        or else (not Is_Server and then SType = Stream_Type_Client_Bidi);
      Local_Uni  : constant Boolean :=
        (Is_Server and then SType = Stream_Type_Server_Uni)
        or else (not Is_Server and then SType = Stream_Type_Client_Uni);
      Found      : Boolean;
      Idx        : Stream_Index;
   begin
      Set_Stream_Error (M, Stream_Ok, Err_No_Error);

      if Peer_Uni then
         Set_Stream_Error (M, Stream_Err_State, Err_Stream_State_Error);
         Status := Invalid_Header;
         return;
      end if;

      Find_Stream (M, Stream_ID, Found, Idx);
      if Found then
         Update_Max_Stream_Data (M, Idx, New_Limit);
         Status := Ok;
         return;
      end if;

      if (Local_Bidi and then Count_Num >= M.Next_Local_Bidi_Count)
        or else (Local_Uni and then Count_Num >= M.Next_Local_Uni_Count)
      then
         Set_Stream_Error (M, Stream_Err_State, Err_Stream_State_Error);
         Status := Invalid_Header;
         return;
      end if;

      Status := Ok;
   end Update_Max_Stream_Data_By_ID;

   procedure Handle_Reset_Stream
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Stream_ID  : VarInt_Value;
      Error_Code : U64;
      Final_Size : VarInt_Value;
      Is_Server  : Boolean;
      Status     : out Status_Code)
   is
      SType    : constant U64 := Stream_ID mod 4;
      Idx      : Stream_Index;
      St       : Status_Code;
      Cur_High : U64;
      Max_Seen : U64;
      New_Byt  : U64 := 0;
   begin
      Set_Stream_Error (M, Stream_Ok, Err_No_Error);

      --  Peer MUST NOT send RESET_STREAM on a locally-initiated unidirectional stream.
      if (Is_Server and then SType = Stream_Type_Server_Uni)
        or else (not Is_Server and then SType = Stream_Type_Client_Uni)
      then
         Set_Stream_Error (M, Stream_Err_State, Err_Stream_State_Error);
         Status := Invalid_Header;
         return;
      end if;

      Open_Peer_Stream (M, Pool, Stream_ID, Is_Server, Idx, St);
      if St /= Ok then
         Status := St;
         return;
      end if;
      pragma Assert (Is_Valid_Stream (M.Streams (Idx)));

      if Final_Size > M.Streams (Idx).Recv_Max_Offset then
         Set_Stream_Error (M, Stream_Err_Flow_Control, Err_Flow_Control_Error);
         Status := Buffer_Too_Small;
         return;
      end if;

      Cur_High :=
        M.Streams (Idx).Recv_Base + U64 (M.Streams (Idx).Recv_Offset);
      Max_Seen := U64'Max (M.Streams (Idx).Max_Recv_Seen, Cur_High);

      if M.Streams (Idx).Has_Fin_Offset then
         if Final_Size /= M.Streams (Idx).Fin_Offset then
            Set_Stream_Error (M, Stream_Err_Final_Size, Err_Final_Size_Error);
            Status := Invalid_Header;
            return;
         end if;
      elsif Final_Size < Max_Seen then
         Set_Stream_Error (M, Stream_Err_Final_Size, Err_Final_Size_Error);
         Status := Invalid_Header;
         return;
      end if;

      if Final_Size > Cur_High then
         New_Byt := Final_Size - Cur_High;
         if New_Byt > M.Conn_Max_Data_Recv - M.Conn_Data_Received then
            Set_Stream_Error
              (M, Stream_Err_Flow_Control, Err_Flow_Control_Error);
            Status := Buffer_Too_Small;
            return;
         end if;
      end if;

      declare
         S : Stream_Entry := M.Streams (Idx);
      begin
         Bump_Conn_Recv (M, New_Byt);
         if S.Rx_Buf_Slot > 0 then
            Release_Rx_Slot (Pool, S.Rx_Buf_Slot);
            S.Rx_Buf_Slot := 0;
            S.Recv_Head := 0;
         end if;
         S.Recv_Base := Final_Size;
         S.Recv_Offset := 0;
         S.Recv_Contig := 0;
         S.Recv_Ranges := [others => Empty_Interval];
         S.Has_Fin_Offset := True;
         S.Fin_Offset := Final_Size;
         S.Max_Recv_Seen := Final_Size;
         S.Reset_Received := True;
         S.Reset_Err_Code := Error_Code;
         S.Fin_Received := True;
         S.Fin_Delivered := True;
         if S.Fin_Sent or else S.Reset_Sent or else S.Is_Uni then
            S.State := Closed;
         else
            S.State := Half_Closed_Remote;
         end if;
         pragma Assert (Is_Valid_Stream (S));
         pragma
           Assert
             (for all I in Stream_Index => Is_Valid_Stream (M.Streams (I)));
         Store_Valid_Stream (M, Idx, S);
      end;
      Status := Ok;
   end Handle_Reset_Stream;

   procedure Handle_Stop_Sending
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Stream_ID  : VarInt_Value;
      Error_Code : U64;
      Is_Server  : Boolean;
      Status     : out Status_Code)
   is
      SType : constant U64 := Stream_ID mod 4;
      Idx   : Stream_Index;
      St    : Status_Code;
   begin
      Set_Stream_Error (M, Stream_Ok, Err_No_Error);

      --  Peer MUST NOT send STOP_SENDING on a peer-initiated unidirectional stream.
      if (Is_Server and then SType = Stream_Type_Client_Uni)
        or else (not Is_Server and then SType = Stream_Type_Server_Uni)
      then
         Set_Stream_Error (M, Stream_Err_State, Err_Stream_State_Error);
         Status := Invalid_Header;
         return;
      end if;

      Open_Peer_Stream (M, Pool, Stream_ID, Is_Server, Idx, St);
      if St /= Ok then
         Status := St;
         return;
      end if;

      declare
         S : Stream_Entry := M.Streams (Idx);
      begin
         pragma Assert (S.State /= Unused);
         pragma Assert (Is_Valid_Stream (S));
         pragma Assert (S.Send_Base <= U64'Last - U64 (S.Send_Offset));
         pragma Assert (S.Send_Base + U64 (S.Send_Offset) <= S.Send_Max_Offset);
         S.Stop_Sending_Recv := True;
         S.Stop_Sending_Err := Error_Code;
         if not S.Fin_Sent and then not S.Reset_Sent then
            S.Reset_Pending := True;
            S.Reset_Err_Code := Error_Code;
            M.Has_Pending_Reset_Flag := True;
         end if;
         if S.Fin_Received or else S.Is_Uni then
            S.State := Closed;
         else
            S.State := Half_Closed_Local;
         end if;
         pragma Assert (Is_Valid_Stream (S));
         pragma
           Assert
             (for all I in Stream_Index => Is_Valid_Stream (M.Streams (I)));
         Store_Valid_Stream (M, Idx, S);
      end;
      Status := Ok;
   end Handle_Stop_Sending;

   procedure Next_Reset_Frame
     (M          : in out Stream_Manager;
      Pool       : in out Stream_Buf_Pool;
      Found      : out Boolean;
      Stream_ID  : out VarInt_Value;
      Error_Code : out U64;
      Final_Size : out VarInt_Value)
   is
      Cur_Sent : U64;
   begin
      Found := False;
      Stream_ID := 0;
      Error_Code := 0;
      Final_Size := 0;
      if not M.Has_Pending_Reset_Flag then
         return;
      end if;
      for I in Stream_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if M.Streams (I).State /= Unused and then M.Streams (I).Reset_Pending
         then
            declare
               S : Stream_Entry := M.Streams (I);
            begin
               Cur_Sent := S.Send_Base + U64 (S.Send_Offset);
               Cur_Sent := U64'Max (S.Max_Sent_Offset, Cur_Sent);
               Stream_ID := S.ID;
               Error_Code := S.Stop_Sending_Err;
               Final_Size :=
                 (if Cur_Sent <= Max_VarInt then Cur_Sent else Max_VarInt);
               if S.Tx_Buf_Slot > 0 then
                  Release_Tx_Slot (Pool, S.Tx_Buf_Slot);
                  S.Tx_Buf_Slot := 0;
                  S.Send_Head := 0;
               end if;
               S.Reset_Pending := False;
               S.Reset_Sent := True;
               S.Send_Offset := 0;
               S.Send_Next := 0;
               S.Fin_Sent := True;
               S.Fin_Dispatched := True;
               if S.Fin_Received or else S.Is_Uni then
                  S.State := Closed;
               else
                  S.State := Half_Closed_Local;
               end if;
               pragma Assert (Is_Valid_Stream (S));
               Store_Valid_Stream (M, I, S);
            end;
            Found := True;
            return;
         end if;
      end loop;
      M.Has_Pending_Reset_Flag := False;
   end Next_Reset_Frame;

   procedure Clear_Pending_Stream_Flow (M : in out Stream_Manager)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M) and then M.Streams = M'Old.Streams
   is
   begin
      M.Pending_Stream_Flow := False;
   end Clear_Pending_Stream_Flow;

   procedure Consume_Flow_Updates
     (M            : in out Stream_Manager;
      Need_Conn    : out Boolean;
      Conn_Limit   : out VarInt_Value;
      Need_Stream  : out Boolean;
      Stream_ID    : out VarInt_Value;
      Stream_Limit : out VarInt_Value) is
   begin
      Need_Conn := M.Pending_Max_Data;
      Conn_Limit :=
        (if M.Conn_Max_Data_Recv <= Max_VarInt
         then M.Conn_Max_Data_Recv
         else Max_VarInt);
      M.Pending_Max_Data := False;

      Need_Stream := False;
      Stream_ID := 0;
      Stream_Limit := 0;
      if not M.Pending_Stream_Flow then
         return;
      end if;
      for I in Stream_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if M.Streams (I).State /= Unused
           and then M.Streams (I).Pending_Max_Stream_Data
         then
            declare
               S : Stream_Entry := M.Streams (I);
            begin
               Need_Stream := True;
               Stream_ID := S.ID;
               Stream_Limit :=
                 (if S.Recv_Max_Offset <= Max_VarInt
                  then S.Recv_Max_Offset
                  else Max_VarInt);
               S.Pending_Max_Stream_Data := False;
               pragma Assert (Is_Valid_Stream (S));
               Store_Valid_Stream (M, I, S);
            end;
            return;
         end if;
      end loop;
      Clear_Pending_Stream_Flow (M);
   end Consume_Flow_Updates;

   procedure Bump_Closed_Peer_Counter
     (M      : in out Stream_Manager;
      Is_Uni : Boolean)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M) and then M.Streams = M'Old.Streams
   is
   begin
      if Is_Uni then
         if M.Closed_Peer_Uni < Protocol_Max_Streams then
            M.Closed_Peer_Uni := M.Closed_Peer_Uni + 1;
         end if;
      else
         if M.Closed_Peer_Bidi < Protocol_Max_Streams then
            M.Closed_Peer_Bidi := M.Closed_Peer_Bidi + 1;
         end if;
      end if;
   end Bump_Closed_Peer_Counter;

   procedure Apply_Max_Streams_Bump
     (M         : in out Stream_Manager;
      Need_Bidi : out Boolean;
      Bidi_Max  : out VarInt_Value;
      Need_Uni  : out Boolean;
      Uni_Max   : out VarInt_Value)
   with
     Pre  => Is_Valid_Manager (M),
     Post => Is_Valid_Manager (M)
       and then M.Streams = M'Old.Streams
       and then Is_Valid_Protocol_Max_Streams (Bidi_Max)
       and then Is_Valid_Protocol_Max_Streams (Uni_Max)
   is
      Add : U64;
   begin
      Need_Bidi := False;
      Bidi_Max  := M.Recv_Max_Streams_Bidi;
      Need_Uni  := False;
      Uni_Max   := M.Recv_Max_Streams_Uni;

      if M.Closed_Peer_Bidi >= 4 and then M.Recv_Max_Streams_Bidi < Protocol_Max_Streams then
         Add := U64'Min (M.Closed_Peer_Bidi, Protocol_Max_Streams - M.Recv_Max_Streams_Bidi);
         M.Recv_Max_Streams_Bidi := M.Recv_Max_Streams_Bidi + Add;
         M.Closed_Peer_Bidi      := 0;
         Need_Bidi               := True;
         Bidi_Max                := M.Recv_Max_Streams_Bidi;
      end if;

      if M.Closed_Peer_Uni >= 4 and then M.Recv_Max_Streams_Uni < Protocol_Max_Streams then
         Add := U64'Min (M.Closed_Peer_Uni, Protocol_Max_Streams - M.Recv_Max_Streams_Uni);
         M.Recv_Max_Streams_Uni := M.Recv_Max_Streams_Uni + Add;
         M.Closed_Peer_Uni      := 0;
         Need_Uni               := True;
         Uni_Max                := M.Recv_Max_Streams_Uni;
      end if;
   end Apply_Max_Streams_Bump;

   procedure Consume_Stream_Limit_Updates
     (M         : in out Stream_Manager;
      Need_Bidi : out Boolean;
      Bidi_Max  : out VarInt_Value;
      Need_Uni  : out Boolean;
      Uni_Max   : out VarInt_Value)
   is
   begin
      for I in Stream_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if M.Streams (I).State = Closed
           and then not M.Streams (I).Is_Local
           and then not M.Streams (I).Counted_Closed
         then
            declare
               S : Stream_Entry := M.Streams (I);
            begin
               S.Counted_Closed := True;
               pragma Assert (Is_Valid_Stream (S));
               Store_Valid_Stream (M, I, S);
               Bump_Closed_Peer_Counter (M, S.Is_Uni);
            end;
         end if;
      end loop;
      Apply_Max_Streams_Bump (M, Need_Bidi, Bidi_Max, Need_Uni, Uni_Max);
   end Consume_Stream_Limit_Updates;

   procedure Check_Peer_Flow_Blocked
     (M              : Stream_Manager;
      Conn_Blocked   : out Boolean;
      Conn_Limit     : out VarInt_Value;
      Stream_Blocked : out Boolean;
      Blocked_SID    : out VarInt_Value;
      Stream_Limit   : out VarInt_Value) is
   begin
      Conn_Blocked := M.Conn_Data_Sent >= M.Conn_Max_Data_Send;
      Conn_Limit :=
        (if M.Conn_Max_Data_Send <= Max_VarInt
         then M.Conn_Max_Data_Send
         else Max_VarInt);
      Stream_Blocked := False;
      Blocked_SID := 0;
      Stream_Limit := 0;

      for I in Stream_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if M.Streams (I).State /= Unused
           and then
             M.Streams (I).Send_Base
             <= U64'Last - U64 (M.Streams (I).Send_Offset)
           and then
             M.Streams (I).Send_Base + U64 (M.Streams (I).Send_Offset)
             >= M.Streams (I).Send_Max_Offset
         then
            Stream_Blocked := True;
            Blocked_SID := M.Streams (I).ID;
            Stream_Limit :=
              (if M.Streams (I).Send_Max_Offset <= Max_VarInt
               then M.Streams (I).Send_Max_Offset
               else Max_VarInt);
            return;
         end if;
      end loop;
   end Check_Peer_Flow_Blocked;

   procedure Set_Stream_Priority
     (M           : in out Stream_Manager;
      Stream_ID   : VarInt_Value;
      Urgency     : Stream_Urgency;
      Incremental : Boolean;
      Found       : out Boolean)
   is
   begin
      Found := False;
      for I in Stream_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if M.Streams (I).State /= Unused and then M.Streams (I).ID = Stream_ID then
            declare
               S : Stream_Entry := M.Streams (I);
            begin
               S.Urgency     := Urgency;
               S.Incremental := Incremental;
               Store_Valid_Stream (M, I, S);
            end;
            Found := True;
            return;
         end if;
      end loop;
   end Set_Stream_Priority;

   procedure Set_H3_Responded
     (M         : in out Stream_Manager;
      Stream_ID : VarInt_Value)
   is
   begin
      for I in Stream_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if M.Streams (I).State /= Unused and then M.Streams (I).ID = Stream_ID then
            declare
               S : Stream_Entry := M.Streams (I);
            begin
               S.H3_Responded := True;
               Store_Valid_Stream (M, I, S);
            end;
            return;
         end if;
      end loop;
   end Set_H3_Responded;

   function Is_H3_Responded
     (M         : Stream_Manager;
      Stream_ID : VarInt_Value) return Boolean
   is
   begin
      for I in Stream_Index loop
         if M.Streams (I).State /= Unused and then M.Streams (I).ID = Stream_ID then
            return M.Streams (I).H3_Responded;
         end if;
      end loop;
      return False;
   end Is_H3_Responded;

   procedure Get_H3_Stream_State
     (M         : Stream_Manager;
      Stream_ID : VarInt_Value;
      Found     : out Boolean;
      St_Out    : out H3_Stream_State)
   is
   begin
      Found  := False;
      St_Out :=
        (Responded   => False,
         Mode        => 0,
         File_Slot   => 0,
         Frag_Slot   => 0,
         Rem_Data    => 0,
         Static_Off  => 0,
         Static_Size => 0);
      for I in Stream_Index loop
         pragma Loop_Invariant
           (not Found
            and then (for all J in Stream_Index'First .. I - 1 =>
                        M.Streams (J).State = Unused or else M.Streams (J).ID /= Stream_ID));
         if M.Streams (I).State /= Unused and then M.Streams (I).ID = Stream_ID then
            Found  := True;
            St_Out :=
              (Responded   => M.Streams (I).H3_Responded,
               Mode        => M.Streams (I).H3_Mode,
               File_Slot   => M.Streams (I).H3_File_Slot,
               Frag_Slot   => M.Streams (I).H3_Frag_Slot,
               Rem_Data    => M.Streams (I).H3_Rem_Data,
               Static_Off  => M.Streams (I).H3_Static_Off,
               Static_Size => M.Streams (I).H3_Static_Size);
            return;
         end if;
      end loop;
   end Get_H3_Stream_State;

   procedure Set_H3_Stream_State
     (M         : in out Stream_Manager;
      Stream_ID : VarInt_Value;
      St_In     : H3_Stream_State)
   is
   begin
      for I in Stream_Index loop
         pragma Loop_Invariant (Is_Valid_Manager (M));
         if M.Streams (I).State /= Unused and then M.Streams (I).ID = Stream_ID then
            declare
               S : Stream_Entry := M.Streams (I);
            begin
               S.H3_Responded   := St_In.Responded;
               S.H3_Mode        := St_In.Mode;
               S.H3_File_Slot   := St_In.File_Slot;
               S.H3_Frag_Slot   := St_In.Frag_Slot;
               S.H3_Rem_Data    := St_In.Rem_Data;
               S.H3_Static_Off  := St_In.Static_Off;
               S.H3_Static_Size := St_In.Static_Size;
               Store_Valid_Stream (M, I, S);
            end;
            return;
         end if;
      end loop;
   end Set_H3_Stream_State;

end Sparquic.Stream;
