<?php

use Illuminate\Http\Request;

class C
{
    public function handle(Request $request)
        {
            $v = $request->input('v');
            include('pages/' . $v . '.php');
        }
}
