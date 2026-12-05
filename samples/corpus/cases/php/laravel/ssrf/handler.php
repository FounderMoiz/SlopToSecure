<?php

use Illuminate\Http\Request;

class C
{
    public function handle(Request $request)
        {
            $v = $request->input('v');
            $html = file_get_contents($v);
        }
}
