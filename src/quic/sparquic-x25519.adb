pragma SPARK_Mode (On);

with Sparquic.HW_Crypto;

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
         Acc := Acc or K (I);
      end loop;
      return Acc = 0;
   end Is_All_Zero;

end Sparquic.X25519;
