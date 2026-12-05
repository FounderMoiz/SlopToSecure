<?php

use Illuminate\Http\Request;

class C
{
    public function handle(Request $request)
        {
            $v = $request->input('v');
            $r = mysqli_query($conn, "SELECT * FROM t WHERE c = '" . $v . "'");
        }
}
