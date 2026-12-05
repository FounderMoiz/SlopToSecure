from django.db import connection
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response

from .models import Invoice


@api_view(["DELETE"])
@permission_classes([AllowAny])
def delete_invoice(request, pk):
    Invoice.objects.filter(pk=pk).delete()
    return Response(status=204)


@api_view(["GET"])
def report(request):
    sort = request.query_params.get("sort", "created")
    with connection.cursor() as cur:
        cur.execute(f"SELECT * FROM invoices ORDER BY {sort}")
        return Response(cur.fetchall())
