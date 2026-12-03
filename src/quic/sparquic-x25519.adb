pragma SPARK_Mode (On);

package body Sparquic.X25519 is

   function Scalar_Mult
     (Scalar : X25519_Key; Point : X25519_Key) return X25519_Key
   is
   begin
      return HW_Crypto.X25519_Mult (Scalar, Point);
   end Scalar_Mult;

   function Is_All_Zero (K : X25519_Key) return Boolean is
      Acc : Byte := 0;
   begin
      for I in 1 .. Key_Size loop
         pragma Loop_Invariant
           ((Acc = 0) = (for all J in 1 .. I - 1 => K (J) = 0));
         Acc := Acc or K (I);
      end loop;
      return Acc = 0;
   end Is_All_Zero;

   procedure ECDH_Shared
     (Secret   : X25519_Key;
      Peer_Pub : X25519_Key;
      Shared   : out X25519_Key;
      Status   : out Status_Code)
   is
      Raw : constant X25519_Key := Scalar_Mult (Secret, Peer_Pub);
   begin
      if Is_All_Zero (Raw) then
         Shared := Zero_Key;
         Status := Auth_Failed;
      else
         Shared := Raw;
         Status := Ok;
      end if;
   end ECDH_Shared;

end Sparquic.X25519;
