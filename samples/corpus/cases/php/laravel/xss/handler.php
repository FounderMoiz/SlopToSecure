<?php

use Illuminate\Http\Request;

class C
{
    public function handle(Request $request)
        {
            $v = $request->input('v');
            echo '<p>' . $v . '</p>';
        }
}
