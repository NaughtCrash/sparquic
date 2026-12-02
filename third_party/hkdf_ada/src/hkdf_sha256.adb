with HMAC_SHA256;

package body HKDF_SHA256 is

   pragma SPARK_Mode;

   procedure Extract (Salt : Byte_Array;
                      IKM  : Byte_Array;
                      PRK  : out PRK_Type)
   is
      Digest : HMAC_SHA256.HMAC_Digest;
   begin
      if Salt'Length = 0 then
         declare
            Zero_Salt : constant Byte_Array (1 .. Hash_Len) :=
              [others => 0];
         begin
            HMAC_SHA256.Compute (Zero_Salt, IKM, Digest);
         end;
      else
         HMAC_SHA256.Compute (Salt, IKM, Digest);
      end if;
      PRK := System.Storage_Elements.Storage_Array (Digest);
   end Extract;

   procedure Expand (PRK  : PRK_Type;
                     Info : Byte_Array;
                     OKM  : out Byte_Array)
   is
      use System.Storage_Elements;

      N : constant Natural :=
        Natural ((OKM'Length + Hash_Len - 1) / Hash_Len);

      T_Prev : Byte_Array (1 .. Hash_Len) := [others => 0];
      T_Curr : Byte_Array (1 .. Hash_Len);
      Digest : HMAC_SHA256.HMAC_Digest;
      Offset : Storage_Offset := OKM'First;

      --  Reusable message buffer: T_prev(32) || info || counter(1).
      --  For I=1 only info || counter is used (starting at Hash_Len+1).
      Msg : Byte_Array
        (1 .. Hash_Len + Info'Length + 1) := [others => 0];
   begin
      OKM := [others => 0];

      for I in 1 .. N loop
         pragma Loop_Invariant (Offset >= OKM'First);
         pragma Loop_Invariant
           (Offset = OKM'First
              + Storage_Offset (I - 1) * Hash_Len);
         pragma Loop_Invariant (Offset <= OKM'Last);
         pragma Loop_Invariant (I <= 255);

         --  Build message: [T_prev ||] info || counter
         Msg (Hash_Len + 1 .. Hash_Len + Info'Length) := Info;
         Msg (Msg'Last) := Storage_Element (I);

         if I = 1 then
            --  T(1) = HMAC(PRK, info || counter)
            Msg (1 .. Hash_Len) := [others => 0];
            HMAC_SHA256.Compute
              (PRK,
               Msg (Hash_Len + 1 .. Msg'Last),
               Digest);
         else
            --  T(i) = HMAC(PRK, T(i-1) || info || counter)
            Msg (1 .. Hash_Len) := T_Prev;
            HMAC_SHA256.Compute (PRK, Msg, Digest);
         end if;
         T_Curr := System.Storage_Elements.Storage_Array (Digest);

         --  Copy relevant bytes to OKM
         declare
            Remaining : constant Storage_Offset :=
              OKM'Last - Offset + 1;
            Copy_Len  : constant Storage_Offset :=
              Storage_Offset'Min (Hash_Len, Remaining);
         begin
            OKM (Offset .. Offset + Copy_Len - 1) :=
              T_Curr (1 .. Copy_Len);
            Offset := Offset + Copy_Len;
         end;

         T_Prev := T_Curr;
      end loop;

      --  Scrub intermediate key material from the stack.
      --  pragma Inspection_Point prevents dead-store elimination.
      pragma Warnings (Off, "unused assignment");
      T_Prev := [others => 0];
      pragma Inspection_Point (T_Prev);
      T_Curr := [others => 0];
      pragma Inspection_Point (T_Curr);
      Msg := [others => 0];
      pragma Inspection_Point (Msg);
      Digest := [others => 0];
      pragma Inspection_Point (Digest);
      pragma Warnings (On, "unused assignment");
   end Expand;

end HKDF_SHA256;
