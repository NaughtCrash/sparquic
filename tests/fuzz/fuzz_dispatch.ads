with Interfaces.C;
with System;

package Fuzz_Dispatch is
   procedure Fuzz_Dispatch_Input
     (Mode     : Interfaces.C.int;
      Data_Ptr : System.Address;
      Len      : Interfaces.C.int)
   with
     Export        => True,
     Convention    => C,
     External_Name => "sparquic_fuzz_dispatch";
end Fuzz_Dispatch;
