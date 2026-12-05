<?php

use Illuminate\Http\Request;

class C
{
    public function handle(Request $request)
        {
            $v = $request->input('v');
            system('ping -c 1 ' . $v);
        }
}
