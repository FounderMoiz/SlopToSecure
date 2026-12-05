<?php

function handle()
{
    $v = $_POST['v'];
    system('ping -c 1 ' . $v);
}
